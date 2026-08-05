<?php

declare(strict_types=1);

if (!defined('IN_MYBB') || !defined('IN_ADMINCP')) {
    die('Direct initialization of this file is not allowed.');
}

$lang->load('mybb_mcp');
require_once MYBB_ROOT.'inc/plugins/mybb_mcp/bootstrap.php';

$page->add_breadcrumb_item($lang->mybb_mcp_name, 'index.php?module=config-mybb_mcp');
$action = $mybb->get_input('action');
$oauth = \MybbMcp\Auth\OAuthService::fromGlobals();

if ($mybb->request_method === 'post') {
    verify_post_check($mybb->get_input('my_post_key'));
    if ($action === 'revoke_client') {
        $oauth->revokeClient($mybb->get_input('client_id'));
        flash_message($lang->mybb_mcp_revoked, 'success');
    }
    admin_redirect('index.php?module=config-mybb_mcp&view=clients');
}

$view = $mybb->get_input('view') ?: 'overview';
$view = in_array($view, ['overview', 'clients', 'grants', 'audit'], true) ? $view : 'overview';
$tabs = [
    'overview' => ['title' => $lang->mybb_mcp_overview, 'link' => 'index.php?module=config-mybb_mcp'],
    'clients' => ['title' => $lang->mybb_mcp_clients, 'link' => 'index.php?module=config-mybb_mcp&amp;view=clients'],
    'grants' => ['title' => $lang->mybb_mcp_grants, 'link' => 'index.php?module=config-mybb_mcp&amp;view=grants'],
    'audit' => ['title' => $lang->mybb_mcp_audit, 'link' => 'index.php?module=config-mybb_mcp&amp;view=audit'],
];
$page->output_header($lang->mybb_mcp_name);
$page->output_nav_tabs($tabs, $view);

if ($view === 'overview') {
    $query = $db->simple_select('settinggroups', 'gid', "name IN ('mybb_mcp','MyBB MCP Server')", ['limit' => 1]);
    $gid = (int) $db->fetch_field($query, 'gid');
    $table = new Table();
    $table->construct_header($lang->mybb_mcp_item);
    $table->construct_header($lang->mybb_mcp_value);
    $table->construct_cell('<strong>'.$lang->mybb_mcp_status.'</strong>');
    $table->construct_cell(\MybbMcp\Config\Settings::enabled() ? $lang->mybb_mcp_active : $lang->mybb_mcp_inactive);
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_oauth_issuer.'</strong>');
    $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Auth\OAuthMetadata::issuer()));
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_resource.'</strong>');
    $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Auth\OAuthMetadata::resource()));
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_public_resource.'</strong>');
    $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Auth\OAuthMetadata::publicResource()));
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_settings.'</strong>');
    $table->construct_cell('<a href="index.php?module=config-settings&amp;action=change&amp;gid='.$gid.'">'.$lang->mybb_mcp_manage_settings.'</a>');
    $table->construct_row();
    $table->output($lang->mybb_mcp_overview);
} elseif ($view === 'clients') {
    $table = new Table();
    foreach ([$lang->mybb_mcp_client, $lang->mybb_mcp_scopes, $lang->mybb_mcp_created, $lang->mybb_mcp_status, $lang->mybb_mcp_actions] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->query('SELECT c.*, cm.client_id_url, cm.fetched_at, cm.expires_at FROM '.TABLE_PREFIX.'mcp_oauth_clients c LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_cimd_clients cm ON (cm.client_key=c.client_id) ORDER BY c.created_at DESC LIMIT 200');
    $rowCount = 0;
    while ($client = $db->fetch_array($query)) {
        ++$rowCount;
        $isCimd = trim((string) $client['client_id_url']) !== '';
        $clientType = $isCimd ? $lang->mybb_mcp_client_type_cimd : $lang->mybb_mcp_client_type_dcr;
        $presentedClientId = $isCimd ? (string) $client['client_id_url'] : (string) $client['client_id'];
        $table->construct_cell(htmlspecialchars_uni($client['client_name']).'<br><small><strong>'.htmlspecialchars_uni($clientType).'</strong> &middot; <span style="word-break:break-all">'.htmlspecialchars_uni($presentedClientId).'</span></small>');
        $table->construct_cell(htmlspecialchars_uni($client['requested_scopes']));
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($client['created_at']) ?? ''));
        $clientStatus = $client['revoked_at'] ? $lang->mybb_mcp_inactive : $lang->mybb_mcp_active;
        if ($isCimd) {
            $fetched = \MybbMcp\Mybb\Formats::date($client['fetched_at']);
            $expires = \MybbMcp\Mybb\Formats::date($client['expires_at']);
            $cacheStatus = (int) $client['expires_at'] > TIME_NOW
                ? $lang->sprintf($lang->mybb_mcp_cimd_cached_until, $expires ?? '&mdash;')
                : $lang->mybb_mcp_cimd_cache_expired;
            $clientStatus .= '<br><small>'.htmlspecialchars_uni($cacheStatus);
            if ($fetched !== null) {
                $clientStatus .= '<br>'.htmlspecialchars_uni($lang->sprintf($lang->mybb_mcp_cimd_fetched_at, $fetched));
            }
            $clientStatus .= '</small>';
        }
        $table->construct_cell($clientStatus);
        $form = '';
        if (!$client['revoked_at']) {
            $form = '<form method="post" action="index.php?module=config-mybb_mcp&amp;action=revoke_client"><input type="hidden" name="my_post_key" value="'.htmlspecialchars_uni($mybb->post_code).'"><input type="hidden" name="client_id" value="'.htmlspecialchars_uni($client['client_id']).'"><button type="submit">'.$lang->mybb_mcp_revoke.'</button></form>';
        }
        $table->construct_cell($form);
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_clients, ['colspan' => 5, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_clients);
} elseif ($view === 'grants') {
    $table = new Table();
    foreach ([$lang->mybb_mcp_user, $lang->mybb_mcp_client, $lang->mybb_mcp_scopes, $lang->mybb_mcp_status, $lang->mybb_mcp_updated] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->query('SELECT g.*, c.client_name, u.username FROM '.TABLE_PREFIX.'mcp_oauth_grants g LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_clients c ON (c.client_id=g.client_id) LEFT JOIN '.TABLE_PREFIX.'users u ON (u.uid=g.uid) ORDER BY g.updated_at DESC LIMIT 200');
    $rowCount = 0;
    while ($grant = $db->fetch_array($query)) {
        ++$rowCount;
        $table->construct_cell(htmlspecialchars_uni($grant['username']).' (#'.(int) $grant['uid'].')');
        $table->construct_cell(htmlspecialchars_uni($grant['client_name']));
        $table->construct_cell(htmlspecialchars_uni($grant['scopes']));
        $table->construct_cell($grant['revoked_at'] ? $lang->mybb_mcp_inactive : $lang->mybb_mcp_active);
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($grant['updated_at']) ?? ''));
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_grants, ['colspan' => 5, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_grants);
} else {
    $table = new Table();
    foreach ([$lang->mybb_mcp_created, $lang->mybb_mcp_user, $lang->mybb_mcp_client, $lang->mybb_mcp_tool, $lang->mybb_mcp_status, $lang->mybb_mcp_metadata] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->simple_select('mcp_audit', '*', '', ['order_by' => 'audit_id', 'order_dir' => 'DESC', 'limit' => 200]);
    $rowCount = 0;
    while ($entry = $db->fetch_array($query)) {
        ++$rowCount;
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($entry['created_at']) ?? ''));
        $table->construct_cell('#'.(int) $entry['uid']);
        $table->construct_cell(htmlspecialchars_uni($entry['client_id']));
        $table->construct_cell(htmlspecialchars_uni($entry['tool_name']));
        $table->construct_cell(htmlspecialchars_uni($entry['status_value']));
        $table->construct_cell('<code>'.htmlspecialchars_uni($entry['metadata_json']).'</code>');
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_audit_entries, ['colspan' => 6, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_audit);
}

$page->output_footer();
