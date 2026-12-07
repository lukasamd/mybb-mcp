<?php

declare(strict_types=1);

if (!defined('IN_MYBB') || !defined('IN_ADMINCP')) {
    die('Direct initialization of this file is not allowed.');
}

global $db, $lang, $mybb, $page;

$lang->load('mybb_mcp');
require_once MYBB_ROOT.'inc/plugins/mybb_mcp/bootstrap.php';

$page->add_breadcrumb_item($lang->mybb_mcp_name, 'index.php?module=config-mybb_mcp');
$action = (string) $mybb->get_input('action');
$database = \MybbMcp\Database\MybbDatabase::fromGlobals();
$oauth = \MybbMcp\Auth\OAuthService::fromGlobals();
$adminUid = (int) ($mybb->user['uid'] ?? 0);

if ($mybb->request_method === 'post') {
    verify_post_check((string) $mybb->get_input('my_post_key'));
    if ($action === 'revoke_client') {
        $oauth->revokeClient((string) $mybb->get_input('client_id'), $adminUid);
        flash_message($lang->mybb_mcp_revoked, 'success');
        admin_redirect('index.php?module=config-mybb_mcp&view=clients');
    } elseif ($action === 'revoke_grant') {
        $revoked = $oauth->revokeGrantByAdmin((string) $mybb->get_input('grant_id'), $adminUid);
        flash_message($revoked ? $lang->mybb_mcp_revoked : $lang->mybb_mcp_action_noop, $revoked ? 'success' : 'error');
        admin_redirect('index.php?module=config-mybb_mcp&view=grants');
    } elseif ($action === 'purge_cimd_cache') {
        $purged = \MybbMcp\Auth\CimdClientResolver::fromDatabase($database)->purgeCache((string) $mybb->get_input('client_id'));
        flash_message($purged ? $lang->mybb_mcp_cimd_cache_purged : $lang->mybb_mcp_action_noop, $purged ? 'success' : 'error');
        admin_redirect('index.php?module=config-mybb_mcp&view=clients');
    } elseif ($action === 'rotate_jwe_key') {
        try {
            $newKid = \MybbMcp\Auth\JweKeyStore::fromGlobals()->rotate();
            (new \MybbMcp\Runtime\AuditLogger($database))->logEvent($adminUid, '', 'jwe_key_rotated', 'success', ['kid' => $newKid]);
            flash_message($lang->sprintf($lang->mybb_mcp_jwe_key_rotated, $newKid), 'success');
        } catch (\Throwable $exception) {
            flash_message($lang->sprintf($lang->mybb_mcp_jwe_key_error, $exception->getMessage()), 'error');
        }
        admin_redirect('index.php?module=config-mybb_mcp&view=overview');
    } elseif ($action === 'prune_jwe_keys') {
        try {
            $cutoff = TIME_NOW - \MybbMcp\Config\Settings::refreshTokenTtl();
            $pruned = \MybbMcp\Auth\JweKeyStore::fromGlobals()->pruneRetired($cutoff);
            if ($pruned > 0) {
                (new \MybbMcp\Runtime\AuditLogger($database))->logEvent($adminUid, '', 'jwe_keys_pruned', 'success', ['pruned' => $pruned]);
            }
            flash_message($lang->sprintf($lang->mybb_mcp_jwe_keys_pruned, (string) $pruned), 'success');
        } catch (\Throwable $exception) {
            flash_message($lang->sprintf($lang->mybb_mcp_jwe_key_error, $exception->getMessage()), 'error');
        }
        admin_redirect('index.php?module=config-mybb_mcp&view=overview');
    }
    admin_redirect('index.php?module=config-mybb_mcp');
}

$view = (string) ($mybb->get_input('view') ?: 'overview');
$view = in_array($view, ['overview', 'clients', 'grants', 'audit'], true) ? $view : 'overview';
$tabs = [
    'overview' => ['title' => $lang->mybb_mcp_overview, 'link' => 'index.php?module=config-mybb_mcp'],
    'clients' => ['title' => $lang->mybb_mcp_clients, 'link' => 'index.php?module=config-mybb_mcp&amp;view=clients'],
    'grants' => ['title' => $lang->mybb_mcp_grants, 'link' => 'index.php?module=config-mybb_mcp&amp;view=grants'],
    'audit' => ['title' => $lang->mybb_mcp_audit, 'link' => 'index.php?module=config-mybb_mcp&amp;view=audit'],
];
$page->output_header($lang->mybb_mcp_name);
$page->output_nav_tabs($tabs, $view);

$perPage = 50;
$currentPage = max(1, (int) $mybb->get_input('page'));
$offset = ($currentPage - 1) * $perPage;
$postKey = htmlspecialchars_uni((string) ($mybb->post_code ?? ''));

if ($view === 'overview') {
    $query = $db->simple_select('settinggroups', 'gid', "name IN ('mybb_mcp','MyBB MCP Server')", ['limit' => 1]);
    $gid = (int) $db->fetch_field($query, 'gid');
    $table = new Table();
    $table->construct_header($lang->mybb_mcp_item);
    $table->construct_header($lang->mybb_mcp_value);
    $table->construct_cell('<strong>'.$lang->mybb_mcp_status.'</strong>');
    $table->construct_cell(\MybbMcp\Config\Settings::enabled() ? $lang->mybb_mcp_active : $lang->mybb_mcp_disabled);
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_public_status.'</strong>');
    $table->construct_cell(\MybbMcp\Config\Settings::publicEnabled() ? $lang->mybb_mcp_active : $lang->mybb_mcp_disabled);
    $table->construct_row();
    $table->construct_cell('<strong>'.$lang->mybb_mcp_cimd_status.'</strong>');
    $table->construct_cell(\MybbMcp\Config\Settings::cimdEnabled() ? $lang->mybb_mcp_active : $lang->mybb_mcp_disabled);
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

    // Health & diagnostics table.
    $keyStatus = \MybbMcp\Auth\JweKeyStore::fromGlobals()->status();
    $curlInfo = function_exists('curl_version') ? curl_version() : false;
    $curlText = is_array($curlInfo) ? (string) ($curlInfo['version'] ?? 'unknown') : 'unavailable';
    $aesOk = extension_loaded('openssl') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true);
    $activeClients = (int) $db->fetch_field($db->simple_select('mcp_oauth_clients', 'COUNT(*) AS c', 'revoked_at=0'), 'c');
    $activeGrants = (int) $db->fetch_field($db->simple_select('mcp_oauth_grants', 'COUNT(*) AS c', 'revoked_at=0'), 'c');
    $activeTokens = (int) $db->fetch_field($db->simple_select('mcp_oauth_access_tokens', 'COUNT(*) AS c', 'revoked_at=0 AND expires_at>'.TIME_NOW), 'c');
    $activeFamilies = (int) $db->fetch_field($db->simple_select('mcp_oauth_families', 'COUNT(*) AS c', 'revoked_at=0 AND expires_at>'.TIME_NOW), 'c');
    $taskRow = $db->fetch_array($db->simple_select('tasks', 'enabled,lastrun,nextrun', "file='mybb_mcp_cleanup'", ['limit' => 1]));

    $health = new Table();
    $health->construct_header($lang->mybb_mcp_item);
    $health->construct_header($lang->mybb_mcp_value);

    $health->construct_cell('<strong>'.$lang->mybb_mcp_jwe_keyring.'</strong>');
    if ($keyStatus['valid']) {
        $activeDate = \MybbMcp\Mybb\Formats::date($keyStatus['active_created_at']) ?? '—';
        $keySummary = htmlspecialchars_uni($lang->mybb_mcp_jwe_healthy)
            .' &middot; <code>'.htmlspecialchars_uni((string) $keyStatus['active_kid']).'</code>'
            .' ('.(int) $keyStatus['key_count'].' '.htmlspecialchars_uni($lang->mybb_mcp_jwe_keys_count).', '.htmlspecialchars_uni($activeDate).')'
            .'<div style="margin-top:6px">'
            .'<form method="post" action="index.php?module=config-mybb_mcp&amp;action=rotate_jwe_key" style="display:inline-block;margin-right:8px">'
            .'<input type="hidden" name="my_post_key" value="'.$postKey.'">'
            .'<button type="submit">'.htmlspecialchars_uni($lang->mybb_mcp_jwe_rotate).'</button></form>'
            .'<form method="post" action="index.php?module=config-mybb_mcp&amp;action=prune_jwe_keys" style="display:inline-block">'
            .'<input type="hidden" name="my_post_key" value="'.$postKey.'">'
            .'<button type="submit">'.htmlspecialchars_uni($lang->mybb_mcp_jwe_prune).'</button></form>'
            .'</div>';
    } else {
        $keySummary = '<strong style="color:#991b1b">'.htmlspecialchars_uni((string) ($keyStatus['error'] ?? 'Invalid keyring')).'</strong>';
    }
    $health->construct_cell($keySummary);
    $health->construct_row();

    $health->construct_cell('<strong>'.$lang->mybb_mcp_runtime_env.'</strong>');
    $health->construct_cell(htmlspecialchars_uni('PHP '.PHP_VERSION.' · libcurl '.$curlText.' · AES-256-GCM '.($aesOk ? 'OK' : 'MISSING')));
    $health->construct_row();

    $health->construct_cell('<strong>'.$lang->mybb_mcp_active_counts.'</strong>');
    $health->construct_cell(htmlspecialchars_uni($lang->sprintf(
        $lang->mybb_mcp_active_counts_value,
        (string) $activeClients,
        (string) $activeGrants,
        (string) $activeTokens,
        (string) $activeFamilies,
    )));
    $health->construct_row();

    $health->construct_cell('<strong>'.$lang->mybb_mcp_cleanup_task.'</strong>');
    if (is_array($taskRow)) {
        $taskEnabled = (int) ($taskRow['enabled'] ?? 0) === 1 ? $lang->mybb_mcp_active : $lang->mybb_mcp_disabled;
        $lastRun = \MybbMcp\Mybb\Formats::date($taskRow['lastrun'] ?? 0) ?? '—';
        $nextRun = \MybbMcp\Mybb\Formats::date($taskRow['nextrun'] ?? 0) ?? '—';
        $health->construct_cell(htmlspecialchars_uni($taskEnabled.' · '.$lang->mybb_mcp_last_run.': '.$lastRun.' · '.$lang->mybb_mcp_next_run.': '.$nextRun));
    } else {
        $health->construct_cell(htmlspecialchars_uni($lang->mybb_mcp_disabled));
    }
    $health->construct_row();
    $health->output($lang->mybb_mcp_diagnostics);
} elseif ($view === 'clients') {
    $statusFilter = (string) $mybb->get_input('status');
    $statusFilter = in_array($statusFilter, ['active', 'revoked'], true) ? $statusFilter : 'all';
    $whereSql = match ($statusFilter) {
        'active' => 'WHERE c.revoked_at=0',
        'revoked' => 'WHERE c.revoked_at>0',
        default => '',
    };
    echo '<div style="margin-bottom:10px">'
        .'<a href="index.php?module=config-mybb_mcp&amp;view=clients">'.htmlspecialchars_uni($lang->mybb_mcp_filter_all).'</a> | '
        .'<a href="index.php?module=config-mybb_mcp&amp;view=clients&amp;status=active">'.htmlspecialchars_uni($lang->mybb_mcp_active).'</a> | '
        .'<a href="index.php?module=config-mybb_mcp&amp;view=clients&amp;status=revoked">'.htmlspecialchars_uni($lang->mybb_mcp_inactive).'</a>'
        .'</div>';

    $total = (int) $db->fetch_field($db->query('SELECT COUNT(*) AS c FROM '.TABLE_PREFIX.'mcp_oauth_clients c '.$whereSql), 'c');
    $table = new Table();
    foreach ([$lang->mybb_mcp_client, $lang->mybb_mcp_scopes, $lang->mybb_mcp_created, $lang->mybb_mcp_status, $lang->mybb_mcp_actions] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->query('SELECT c.*, cm.client_id_url, cm.fetched_at, cm.expires_at FROM '.TABLE_PREFIX.'mcp_oauth_clients c LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_cimd_clients cm ON (cm.client_key=c.client_id) '.$whereSql.' ORDER BY c.created_at DESC LIMIT '.$perPage.' OFFSET '.$offset);
    $rowCount = 0;
    while ($client = $db->fetch_array($query)) {
        ++$rowCount;
        $isCimd = trim((string) ($client['client_id_url'] ?? '')) !== '';
        $clientType = $isCimd ? (string) $lang->mybb_mcp_client_type_cimd : (string) $lang->mybb_mcp_client_type_dcr;
        $presentedClientId = $isCimd ? (string) $client['client_id_url'] : (string) $client['client_id'];
        $table->construct_cell(htmlspecialchars_uni((string) ($client['client_name'] ?? '')).'<br><small><strong>'.htmlspecialchars_uni($clientType).'</strong> &middot; <span style="word-break:break-all">'.htmlspecialchars_uni($presentedClientId).'</span></small>');
        $table->construct_cell(htmlspecialchars_uni((string) ($client['requested_scopes'] ?? '')));
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($client['created_at'] ?? 0) ?? ''));
        $clientStatus = !empty($client['revoked_at']) ? (string) $lang->mybb_mcp_inactive : (string) $lang->mybb_mcp_active;
        if ($isCimd) {
            $fetched = \MybbMcp\Mybb\Formats::date($client['fetched_at'] ?? 0);
            $expires = \MybbMcp\Mybb\Formats::date($client['expires_at'] ?? 0);
            $cacheStatus = (int) ($client['expires_at'] ?? 0) > TIME_NOW
                ? (string) $lang->sprintf($lang->mybb_mcp_cimd_cached_until, $expires ?? '—')
                : (string) $lang->mybb_mcp_cimd_cache_expired;
            $clientStatus .= '<br><small>'.htmlspecialchars_uni($cacheStatus);
            if ($fetched !== null) {
                $clientStatus .= '<br>'.htmlspecialchars_uni((string) $lang->sprintf($lang->mybb_mcp_cimd_fetched_at, $fetched));
            }
            $clientStatus .= '</small>';
        }
        $table->construct_cell($clientStatus);
        $actionsHtml = '';
        $safeClientId = htmlspecialchars_uni((string) $client['client_id']);
        if (empty($client['revoked_at'])) {
            $actionsHtml .= '<form method="post" action="index.php?module=config-mybb_mcp&amp;action=revoke_client" style="display:inline-block;margin-right:4px"><input type="hidden" name="my_post_key" value="'.$postKey.'"><input type="hidden" name="client_id" value="'.$safeClientId.'"><button type="submit">'.htmlspecialchars_uni((string) $lang->mybb_mcp_revoke).'</button></form>';
            if ($isCimd) {
                $actionsHtml .= '<form method="post" action="index.php?module=config-mybb_mcp&amp;action=purge_cimd_cache" style="display:inline-block"><input type="hidden" name="my_post_key" value="'.$postKey.'"><input type="hidden" name="client_id" value="'.$safeClientId.'"><button type="submit">'.htmlspecialchars_uni((string) $lang->mybb_mcp_cimd_purge_cache).'</button></form>';
            }
        }
        $table->construct_cell($actionsHtml);
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_clients, ['colspan' => 5, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_clients);
    if ($total > $perPage) {
        $baseUrl = 'index.php?module=config-mybb_mcp&amp;view=clients'.($statusFilter !== 'all' ? '&amp;status='.$statusFilter : '');
        echo multipage($total, $perPage, $currentPage, $baseUrl);
    }
} elseif ($view === 'grants') {
    $statusFilter = (string) $mybb->get_input('status');
    $statusFilter = in_array($statusFilter, ['active', 'revoked'], true) ? $statusFilter : 'all';
    $whereSql = match ($statusFilter) {
        'active' => 'WHERE g.revoked_at=0',
        'revoked' => 'WHERE g.revoked_at>0',
        default => '',
    };
    echo '<div style="margin-bottom:10px">'
        .'<a href="index.php?module=config-mybb_mcp&amp;view=grants">'.htmlspecialchars_uni($lang->mybb_mcp_filter_all).'</a> | '
        .'<a href="index.php?module=config-mybb_mcp&amp;view=grants&amp;status=active">'.htmlspecialchars_uni($lang->mybb_mcp_active).'</a> | '
        .'<a href="index.php?module=config-mybb_mcp&amp;view=grants&amp;status=revoked">'.htmlspecialchars_uni($lang->mybb_mcp_inactive).'</a>'
        .'</div>';

    $total = (int) $db->fetch_field($db->query('SELECT COUNT(*) AS c FROM '.TABLE_PREFIX.'mcp_oauth_grants g '.$whereSql), 'c');
    $table = new Table();
    foreach ([$lang->mybb_mcp_user, $lang->mybb_mcp_client, $lang->mybb_mcp_scopes, $lang->mybb_mcp_status, $lang->mybb_mcp_updated, $lang->mybb_mcp_actions] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->query('SELECT g.*, c.client_name, u.username FROM '.TABLE_PREFIX.'mcp_oauth_grants g LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_clients c ON (c.client_id=g.client_id) LEFT JOIN '.TABLE_PREFIX.'users u ON (u.uid=g.uid) '.$whereSql.' ORDER BY g.updated_at DESC LIMIT '.$perPage.' OFFSET '.$offset);
    $rowCount = 0;
    while ($grant = $db->fetch_array($query)) {
        ++$rowCount;
        $username = (string) ($grant['username'] ?? '');
        $userLabel = ($username !== '' ? htmlspecialchars_uni($username).' ' : '').'(#'.(int) $grant['uid'].')';
        $table->construct_cell($userLabel);
        $table->construct_cell(htmlspecialchars_uni((string) ($grant['client_name'] ?? $grant['client_id'] ?? '')));
        $table->construct_cell(htmlspecialchars_uni((string) ($grant['scopes'] ?? '')));
        $table->construct_cell(!empty($grant['revoked_at']) ? $lang->mybb_mcp_inactive : $lang->mybb_mcp_active);
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($grant['updated_at'] ?? 0) ?? ''));
        $grantAction = '';
        if (empty($grant['revoked_at'])) {
            $grantAction = '<form method="post" action="index.php?module=config-mybb_mcp&amp;action=revoke_grant"><input type="hidden" name="my_post_key" value="'.$postKey.'"><input type="hidden" name="grant_id" value="'.htmlspecialchars_uni((string) $grant['grant_id']).'"><button type="submit">'.htmlspecialchars_uni((string) $lang->mybb_mcp_revoke).'</button></form>';
        }
        $table->construct_cell($grantAction);
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_grants, ['colspan' => 6, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_grants);
    if ($total > $perPage) {
        $baseUrl = 'index.php?module=config-mybb_mcp&amp;view=grants'.($statusFilter !== 'all' ? '&amp;status='.$statusFilter : '');
        echo multipage($total, $perPage, $currentPage, $baseUrl);
    }
} else {
    $toolFilter = trim((string) $mybb->get_input('tool'));
    $statusFilter = trim((string) $mybb->get_input('status'));
    $whereParts = [];
    if ($toolFilter !== '' && preg_match('/^[a-z0-9_]{1,64}$/D', $toolFilter) === 1) {
        $whereParts[] = "a.tool_name='".$db->escape_string($toolFilter)."'";
    } else {
        $toolFilter = '';
    }
    if ($statusFilter !== '' && preg_match('/^[a-z0-9_]{1,32}$/D', $statusFilter) === 1) {
        $whereParts[] = "a.status_value='".$db->escape_string($statusFilter)."'";
    } else {
        $statusFilter = '';
    }
    $whereSql = $whereParts === [] ? '' : 'WHERE '.implode(' AND ', $whereParts);

    echo '<form method="get" action="index.php" style="margin-bottom:10px">'
        .'<input type="hidden" name="module" value="config-mybb_mcp">'
        .'<input type="hidden" name="view" value="audit">'
        .'<label>'.htmlspecialchars_uni((string) $lang->mybb_mcp_tool).': <input type="text" name="tool" value="'.htmlspecialchars_uni($toolFilter).'" size="20"></label> '
        .'<label>'.htmlspecialchars_uni((string) $lang->mybb_mcp_status).': <input type="text" name="status" value="'.htmlspecialchars_uni($statusFilter).'" size="12"></label> '
        .'<button type="submit">'.htmlspecialchars_uni((string) $lang->mybb_mcp_filter_apply).'</button>'
        .'</form>';

    $total = (int) $db->fetch_field($db->query('SELECT COUNT(*) AS c FROM '.TABLE_PREFIX.'mcp_audit a '.$whereSql), 'c');
    $table = new Table();
    foreach ([$lang->mybb_mcp_created, $lang->mybb_mcp_user, $lang->mybb_mcp_client, $lang->mybb_mcp_tool, $lang->mybb_mcp_status, $lang->mybb_mcp_metadata] as $heading) {
        $table->construct_header($heading);
    }
    $query = $db->query('SELECT a.*, u.username FROM '.TABLE_PREFIX.'mcp_audit a LEFT JOIN '.TABLE_PREFIX.'users u ON (u.uid=a.uid) '.$whereSql.' ORDER BY a.audit_id DESC LIMIT '.$perPage.' OFFSET '.$offset);
    $rowCount = 0;
    while ($entry = $db->fetch_array($query)) {
        ++$rowCount;
        $table->construct_cell(htmlspecialchars_uni(\MybbMcp\Mybb\Formats::date($entry['created_at'] ?? 0) ?? ''));
        $username = (string) ($entry['username'] ?? '');
        $uid = (int) ($entry['uid'] ?? 0);
        $userCell = $uid > 0 ? (($username !== '' ? htmlspecialchars_uni($username).' ' : '').'(#'.$uid.')') : '—';
        $table->construct_cell($userCell);
        $table->construct_cell(htmlspecialchars_uni((string) ($entry['client_id'] ?? '')));
        $table->construct_cell(htmlspecialchars_uni((string) ($entry['tool_name'] ?? '')));
        $table->construct_cell(htmlspecialchars_uni((string) ($entry['status_value'] ?? '')));
        $table->construct_cell('<code>'.htmlspecialchars_uni((string) ($entry['metadata_json'] ?? '')).'</code>');
        $table->construct_row();
    }
    if ($rowCount === 0) {
        $table->construct_cell($lang->mybb_mcp_no_audit_entries, ['colspan' => 6, 'class' => 'align_center']);
        $table->construct_row();
    }
    $table->output($lang->mybb_mcp_audit);
    if ($total > $perPage) {
        $baseUrl = 'index.php?module=config-mybb_mcp&amp;view=audit'
            .($toolFilter !== '' ? '&amp;tool='.rawurlencode($toolFilter) : '')
            .($statusFilter !== '' ? '&amp;status='.rawurlencode($statusFilter) : '');
        echo multipage($total, $perPage, $currentPage, $baseUrl);
    }
}

$page->output_footer();
