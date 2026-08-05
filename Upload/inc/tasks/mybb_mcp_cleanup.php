<?php

declare(strict_types=1);

if (!defined('IN_MYBB')) {
    die('Direct initialization of this file is not allowed.');
}

/** @param array<string, mixed> $task */
function task_mybb_mcp_cleanup(array $task): void
{
    global $db;

    $now = TIME_NOW;
    $db->delete_query('mcp_oauth_requests', 'expires_at<'.$now);
    $db->delete_query('mcp_oauth_codes', 'expires_at<'.$now);
    $db->delete_query('mcp_oauth_access_tokens', 'expires_at<'.($now - 86400));
    $db->delete_query('mcp_oauth_refresh_tokens', 'expires_at<'.($now - 86400));
    $db->delete_query('mcp_sessions', 'updated_at<'.($now - 3600));
    $db->delete_query('mcp_idempotency', 'expires_at<'.$now);
    $db->delete_query('mcp_rate_limits', 'window_start<'.($now - 3600));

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
