<?php

declare(strict_types=1);

if (!defined('IN_MYBB')) {
    die('Direct initialization of this file is not allowed.');
}

/** @param array<string, mixed> $task */
function task_mybb_mcp_cleanup(array $task): void
{
    global $db, $mybb;

    $now = TIME_NOW;
    $expiredThreshold = $now - 86400;
    $db->delete_query('mcp_oauth_requests', 'expires_at<'.$now);
    $db->delete_query('mcp_oauth_codes', 'expires_at<'.$now);
    $db->delete_query('mcp_oauth_access_tokens', 'expires_at<'.$expiredThreshold.' OR (revoked_at>0 AND revoked_at<'.$expiredThreshold.')');
    $db->delete_query('mcp_oauth_refresh_tokens', 'expires_at<'.$expiredThreshold.' OR (revoked_at>0 AND revoked_at<'.$expiredThreshold.')');
    if ($db->table_exists('mcp_oauth_families')) {
        $db->delete_query(
            'mcp_oauth_families',
            '(expires_at<'.$expiredThreshold.' OR (revoked_at>0 AND revoked_at<'.$expiredThreshold.'))'
            .' AND family_id NOT IN (SELECT family_id FROM '.TABLE_PREFIX.'mcp_oauth_access_tokens)'
            .' AND family_id NOT IN (SELECT family_id FROM '.TABLE_PREFIX.'mcp_oauth_refresh_tokens)',
        );
    }
    $db->delete_query('mcp_sessions', 'updated_at<'.($now - 3600));
    $db->delete_query('mcp_idempotency', 'expires_at<'.$now);
    $db->delete_query('mcp_rate_limits', 'window_start<'.($now - 3600));

    $retentionDays = isset($mybb->settings['mybb_mcp_audit_retention_days'])
        ? max(0, min(3650, (int) $mybb->settings['mybb_mcp_audit_retention_days']))
        : 90;
    if ($retentionDays > 0 && $db->table_exists('mcp_audit')) {
        $db->delete_query('mcp_audit', 'created_at<'.($now - $retentionDays * 86400));
    }

    $unreferencedClient = 'client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_requests)'
        .' AND client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_grants)'
        .' AND client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_codes)'
        .' AND client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_families)'
        .' AND client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_access_tokens)'
        .' AND client_id NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_refresh_tokens)';
    $dcrRevokedThreshold = $now - (90 * 86400);
    $dcrGuard = $db->table_exists('mcp_oauth_cimd_clients')
        ? ' AND client_id NOT IN (SELECT client_key FROM '.TABLE_PREFIX.'mcp_oauth_cimd_clients)'
        : '';
    $db->delete_query(
        'mcp_oauth_clients',
        'revoked_at>0 AND revoked_at<'.$dcrRevokedThreshold.$dcrGuard.' AND '.$unreferencedClient,
    );

    if ($db->table_exists('mcp_oauth_cimd_clients')) {
        $stale = $now - 2592000;
        $unused = 'last_used_at<'.$stale.' AND fetched_at<'.$stale.' AND created_at<'.$stale;
        $unreferenced = 'client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_requests)'
            .' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_grants)'
            .' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_codes)'
            .' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_families)'
            .' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_access_tokens)'
            .' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_refresh_tokens)';
        $eligible = $unused.' AND '.$unreferenced;
        $db->delete_query(
            'mcp_oauth_clients',
            'revoked_at=0 AND client_id IN (SELECT client_key FROM '.TABLE_PREFIX.'mcp_oauth_cimd_clients WHERE '.$eligible.')',
        );
        $db->delete_query(
            'mcp_oauth_cimd_clients',
            $eligible.' AND client_key NOT IN (SELECT client_id FROM '.TABLE_PREFIX.'mcp_oauth_clients)',
        );
    }
    add_task_log($task, 'Expired MCP and OAuth records were removed.');
}
