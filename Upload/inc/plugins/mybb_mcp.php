<?php

declare(strict_types=1);

if (!defined('IN_MYBB')) {
    die('This file cannot be accessed directly.');
}
if (!isset($plugins) || !is_object($plugins) || !method_exists($plugins, 'add_hook')) {
    throw new RuntimeException('The MyBB plugin manager is not available.');
}

if (defined('IN_ADMINCP')) {
    $plugins->add_hook('admin_config_menu', 'mybb_mcp_admin_menu');
    $plugins->add_hook('admin_config_action_handler', 'mybb_mcp_admin_action');
    $plugins->add_hook('admin_config_permissions', 'mybb_mcp_admin_permissions');
    $plugins->add_hook('admin_config_settings_begin', 'mybb_mcp_admin_settings_language');
} else {
    $plugins->add_hook('usercp_menu', 'mybb_mcp_usercp_menu');
    $plugins->add_hook('usercp_start', 'mybb_mcp_usercp_page');
}

/** @return array<string, string> */
function mybb_mcp_info(): array
{
    global $lang;

    $lang->load('mybb_mcp');

    return [
        'name' => $lang->mybb_mcp_name,
        'description' => $lang->mybb_mcp_description,
        'website' => 'https://tkacz.pro',
        'author' => 'Lukasz Tkacz',
        'authorsite' => 'https://tkacz.pro',
        'version' => '2.1.0',
        'compatibility' => '18*',
        'codename' => 'mybb_mcp',
    ];
}

function mybb_mcp_is_installed(): bool
{
    global $db;

    if (!$db->table_exists('mcp_oauth_clients')) {
        return false;
    }

    $query = $db->simple_select('settinggroups', 'gid', "name IN ('mybb_mcp','MyBB MCP Server')", ['limit' => 1]);

    return (int) $db->fetch_field($query, 'gid') > 0;
}

function mybb_mcp_install(): void
{
    global $cache;

    mybb_mcp_require_runtime();
    require_once __DIR__.'/mybb_mcp/bootstrap.php';

    $database = \MybbMcp\Database\MybbDatabase::fromGlobals();
    (new \MybbMcp\Database\SchemaInstaller($database))->install();
    mybb_mcp_prepare_token_encryption($database);
    mybb_mcp_sync_configuration();
    mybb_mcp_install_task(false);
    rebuild_settings();
    $cache->update_tasks();
}

function mybb_mcp_activate(): void
{
    mybb_mcp_require_runtime();
    require_once __DIR__.'/mybb_mcp/bootstrap.php';
    mybb_mcp_upgrade();
    mybb_mcp_install_task(true);
}

function mybb_mcp_require_runtime(): void
{
    if (!extension_loaded('mbstring')) {
        throw new RuntimeException('MyBB MCP 2.1.0 requires the PHP mbstring extension.');
    }
    if (!extension_loaded('openssl') || !in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
        throw new RuntimeException('MyBB MCP 2.1.0 requires OpenSSL with AES-256-GCM support.');
    }
    if (!extension_loaded('curl') || !function_exists('curl_init')) {
        throw new RuntimeException('MyBB MCP 2.1.0 requires the PHP cURL extension.');
    }
    $curlVersion = curl_version();
    if (!is_array($curlVersion) || (int) ($curlVersion['version_number'] ?? 0) < 0x073d00) {
        throw new RuntimeException('MyBB MCP 2.1.0 requires libcurl 7.61.0 or newer.');
    }
    if (!function_exists('dns_get_record')) {
        throw new RuntimeException('MyBB MCP 2.1.0 requires the PHP dns_get_record function for CIMD SSRF protection.');
    }
}

function mybb_mcp_upgrade(): void
{
    $database = \MybbMcp\Database\MybbDatabase::fromGlobals();
    (new \MybbMcp\Database\SchemaInstaller($database))->install();
    mybb_mcp_prepare_token_encryption($database);
    mybb_mcp_sync_configuration();
    rebuild_settings();
}

function mybb_mcp_prepare_token_encryption(\MybbMcp\Database\MybbDatabase $database): void
{
    if (\MybbMcp\Auth\JweKeyStore::fromGlobals()->ensure()) {
        (new \MybbMcp\Auth\OAuthTokenMigration($database))->invalidateForNewKey();
    }
}

function mybb_mcp_sync_configuration(): void
{
    global $db;

    $groupQuery = $db->simple_select('settinggroups', 'gid,name', "name IN ('mybb_mcp','MyBB MCP Server')", ['limit' => 1]);
    $group = $db->fetch_array($groupQuery);
    if (is_array($group) && (int) $group['gid'] > 0) {
        $gid = (int) $group['gid'];
        $db->update_query('settinggroups', [
            'name' => 'mybb_mcp',
            'title' => 'MyBB MCP Server',
            'description' => 'Remote Model Context Protocol server settings.',
            'disporder' => 80,
            'isdefault' => 0,
        ], 'gid='.$gid);
    } else {
        $gid = (int) $db->insert_query('settinggroups', [
            'name' => 'mybb_mcp',
            'title' => 'MyBB MCP Server',
            'description' => 'Remote Model Context Protocol server settings.',
            'disporder' => 80,
            'isdefault' => 0,
        ]);
    }

    foreach (mybb_mcp_setting_definitions() as $setting) {
        $query = $db->simple_select('settings', 'sid', "name='".$db->escape_string($setting['name'])."'", ['limit' => 1]);
        $sid = (int) $db->fetch_field($query, 'sid');
        $setting['gid'] = $gid;
        if ($sid > 0) {
            unset($setting['name'], $setting['value']);
            $db->update_query('settings', $setting, 'sid='.$sid);
        } else {
            $db->insert_query('settings', $setting);
        }
    }

    foreach (mybb_mcp_template_definitions() as $title => $template) {
        $query = $db->simple_select('templates', 'tid', "title='".$db->escape_string($title)."' AND sid=-1", ['limit' => 1]);
        $tid = (int) $db->fetch_field($query, 'tid');
        $data = ['template' => $db->escape_string($template), 'version' => '1840', 'dateline' => TIME_NOW];
        if ($tid > 0) {
            $db->update_query('templates', $data, 'tid='.$tid);
        } else {
            $data['title'] = $db->escape_string($title);
            $data['sid'] = -1;
            $db->insert_query('templates', $data);
        }
    }
}

/** @return list<array{name: string, title: string, description: string, optionscode: string, value: string, disporder: int}> */
function mybb_mcp_setting_definitions(): array
{
    $settings = [
        ['name' => 'mybb_mcp_enabled', 'title' => 'Enable MCP server', 'description' => 'Enable all MCP and OAuth endpoints.', 'optionscode' => 'yesno', 'value' => '0'],
        ['name' => 'mybb_mcp_public_enabled', 'title' => 'Enable public endpoint', 'description' => 'Allow guest-readable forum data through mcp-public.php.', 'optionscode' => 'yesno', 'value' => '0'],
        ['name' => 'mybb_mcp_public_body_search', 'title' => 'Allow public post-body search', 'description' => 'Allow unauthenticated search_threads calls on mcp-public.php to search inside post bodies (titles_and_posts). Disabled by default to reduce database load.', 'optionscode' => 'yesno', 'value' => '0'],
        ['name' => 'mybb_mcp_cimd_enabled', 'title' => 'Enable CIMD', 'description' => 'Resolve OAuth clients from Client ID Metadata Documents hosted on public HTTPS origins.', 'optionscode' => 'yesno', 'value' => '1'],
        ['name' => 'mybb_mcp_cimd_allowed_hosts', 'title' => 'Allowed CIMD hosts', 'description' => 'Optional comma-separated exact hostnames allowed for Client ID Metadata Documents. Leave empty to allow every public HTTPS host.', 'optionscode' => 'text', 'value' => ''],
        ['name' => 'mybb_mcp_cimd_fetch_limit', 'title' => 'CIMD fetch limit', 'description' => 'Maximum Client ID Metadata Document fetch attempts per minute for an IP address.', 'optionscode' => 'numeric', 'value' => '10'],
        ['name' => 'mybb_mcp_allowed_http_hosts', 'title' => 'Additional HTTP hosts', 'description' => 'Optional comma-separated hostnames accepted by MCP endpoints behind a trusted reverse proxy. The MyBB Board URL host is always accepted.', 'optionscode' => 'text', 'value' => ''],
        ['name' => 'mybb_mcp_allowed_groups', 'title' => 'Allowed user groups', 'description' => 'Primary or additional user groups that may authorize MCP clients.', 'optionscode' => 'groupselect', 'value' => '2'],
        ['name' => 'mybb_mcp_access_token_ttl', 'title' => 'Access token lifetime', 'description' => 'Access token lifetime in seconds.', 'optionscode' => 'numeric', 'value' => '3600'],
        ['name' => 'mybb_mcp_refresh_token_ttl', 'title' => 'Refresh token lifetime', 'description' => 'Refresh token lifetime in seconds.', 'optionscode' => 'numeric', 'value' => '2592000'],
        ['name' => 'mybb_mcp_request_limit', 'title' => 'Request limit', 'description' => 'Maximum requests per minute for an IP and user.', 'optionscode' => 'numeric', 'value' => '120'],
        ['name' => 'mybb_mcp_search_limit', 'title' => 'Search limit', 'description' => 'Maximum search tool calls per minute for an IP and user.', 'optionscode' => 'numeric', 'value' => '20'],
        ['name' => 'mybb_mcp_write_limit', 'title' => 'Write limit', 'description' => 'Maximum write tool calls per minute for a user.', 'optionscode' => 'numeric', 'value' => '20'],
        ['name' => 'mybb_mcp_audit_retention_days', 'title' => 'Audit log retention (days)', 'description' => 'Number of days to retain MCP audit entries before the cleanup task prunes them. Set to 0 to keep indefinitely.', 'optionscode' => 'numeric', 'value' => '90'],
    ];

    foreach (\MybbMcp\Config\Settings::TOOL_NAMES as $toolName) {
        $defaultDisabled = in_array($toolName, \MybbMcp\Config\Settings::DEFAULT_DISABLED_TOOLS, true);
        $settings[] = [
            'name' => 'mybb_mcp_tool_'.$toolName,
            'title' => 'Enable tool: '.$toolName,
            'description' => 'Expose the '.$toolName.' MCP tool when its endpoint and scope allow it.',
            'optionscode' => 'yesno',
            'value' => $defaultDisabled ? '0' : '1',
        ];
    }

    foreach ($settings as $index => $setting) {
        $settings[$index]['disporder'] = $index + 1;
    }

    return $settings;
}

/** @return array<string, string> */
function mybb_mcp_template_definitions(): array
{
    return [
        'mybb_mcp_usercp_nav' => '<tr><td class="trow1 smalltext"><a href="usercp.php?action=mybb_mcp" class="usercp_nav_item usercp_nav_options">{$lang->mybb_mcp_connections}</a></td></tr>',
        'mybb_mcp_usercp' => '<html><head><title>{$mybb->settings[\'bbname\']} - {$lang->mybb_mcp_connections}</title>{$headerinclude}</head><body>{$header}<table width="100%" border="0" align="center"><tr>{$usercpnav}<td valign="top"><table border="0" cellspacing="{$theme[\'borderwidth\']}" cellpadding="{$theme[\'tablespace\']}" class="tborder"><tr><td class="thead"><strong>{$lang->mybb_mcp_connections}</strong></td></tr><tr><td class="trow1 smalltext">{$lang->mybb_mcp_connections_description}</td></tr></table><br /><table border="0" cellspacing="{$theme[\'borderwidth\']}" cellpadding="{$theme[\'tablespace\']}" class="tborder"><tr><td class="tcat"><strong>{$lang->mybb_mcp_application}</strong></td><td class="tcat"><strong>{$lang->mybb_mcp_permissions}</strong></td><td class="tcat"><strong>{$lang->mybb_mcp_status}</strong></td><td class="tcat"><strong>{$lang->mybb_mcp_last_authorized}</strong></td><td class="tcat" width="120"><strong>{$lang->mybb_mcp_actions}</strong></td></tr>{$connection_rows}</table></td></tr></table>{$footer}</body></html>',
        'mybb_mcp_usercp_connection' => '<tr><td class="trow1"><strong>{$name}</strong><br />{$client_details}</td><td class="trow2 smalltext">{$scope_list}</td><td class="trow1">{$status}</td><td class="trow2 smalltext">{$updated}</td><td class="trow1" align="center">{$button}</td></tr>',
    ];
}

function mybb_mcp_deactivate(): void
{
    global $db, $cache;

    $db->update_query('tasks', ['enabled' => 0], "file='mybb_mcp_cleanup'");
    $cache->update_tasks();
}

function mybb_mcp_uninstall(): void
{
    global $db, $cache;

    require_once __DIR__.'/mybb_mcp/bootstrap.php';
    (new \MybbMcp\Database\SchemaInstaller(\MybbMcp\Database\MybbDatabase::fromGlobals()))->uninstall();

    $query = $db->simple_select('settinggroups', 'gid', "name IN ('mybb_mcp','MyBB MCP Server')", ['limit' => 1]);
    $gid = (int) $db->fetch_field($query, 'gid');
    if ($gid > 0) {
        $db->delete_query('settings', 'gid='.$gid);
        $db->delete_query('settinggroups', 'gid='.$gid);
    }
    $db->delete_query('templates', "title IN ('mybb_mcp_usercp_nav','mybb_mcp_usercp','mybb_mcp_usercp_connection')");
    $db->delete_query('tasks', "file='mybb_mcp_cleanup'");
    rebuild_settings();
    $cache->update_tasks();
}

function mybb_mcp_install_task(bool $enabled): void
{
    global $db, $cache;

    require_once MYBB_ROOT.'inc/functions_task.php';
    $query = $db->simple_select('tasks', 'tid', "file='mybb_mcp_cleanup'", ['limit' => 1]);
    $tid = (int) $db->fetch_field($query, 'tid');
    $task = [
        'title' => 'MyBB MCP cleanup',
        'description' => 'Removes expired MCP sessions, OAuth records and CIMD metadata, rate limits, and idempotency keys.',
        'file' => 'mybb_mcp_cleanup',
        'minute' => '17',
        'hour' => '*',
        'day' => '*',
        'month' => '*',
        'weekday' => '*',
        'enabled' => $enabled ? 1 : 0,
        'logging' => 1,
    ];
    $task['nextrun'] = fetch_next_run($task);

    if ($tid > 0) {
        $db->update_query('tasks', $task, 'tid='.$tid);
    } else {
        $db->insert_query('tasks', $task);
    }
    $cache->update_tasks();
}

/** @param array<int|string, array<string, mixed>> $subMenu */
function mybb_mcp_admin_menu(array &$subMenu): void
{
    global $lang;
    $lang->load('mybb_mcp');
    $subMenu['185'] = ['id' => 'mybb_mcp', 'title' => $lang->mybb_mcp_name, 'link' => 'index.php?module=config-mybb_mcp'];
}

/** @param array<string, array<string, mixed>> $actions */
function mybb_mcp_admin_action(array &$actions): void
{
    $actions['mybb_mcp'] = ['active' => 'mybb_mcp', 'file' => 'mybb_mcp.php'];
}

/** @param array<string, mixed> $permissions */
function mybb_mcp_admin_permissions(array &$permissions): void
{
    global $lang;
    $lang->load('mybb_mcp');
    $permissions['mybb_mcp'] = $lang->mybb_mcp_can_manage;
}

function mybb_mcp_admin_settings_language(): void
{
    global $lang;
    $lang->load('mybb_mcp');
}

function mybb_mcp_usercp_menu(): void
{
    global $templates, $lang, $usercpmenu;
    $lang->load('mybb_mcp');
    $item = '';
    eval('$item = "'.$templates->get('mybb_mcp_usercp_nav').'";');
    $usercpmenu .= $item;
}

function mybb_mcp_usercp_page(): void
{
    global $mybb;
    if ($mybb->get_input('action') !== 'mybb_mcp') {
        return;
    }

    require_once __DIR__.'/mybb_mcp/bootstrap.php';
    (new \MybbMcp\Web\UserConnectionsController())->handle();
    exit;
}
