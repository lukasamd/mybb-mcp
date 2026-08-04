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
    add_task_log($task, 'Expired MCP and OAuth records were removed.');
}
