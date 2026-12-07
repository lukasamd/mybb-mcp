<?php

declare(strict_types=1);

define('IN_MYBB', 1);
define('THIS_SCRIPT', '.well-known/oauth-authorization-server');
define('NO_ONLINE', 1);
require_once dirname(__DIR__, 2).'/inc/init.php';
require_once MYBB_ROOT.'inc/plugins/mybb_mcp/bootstrap.php';

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, MCP-Protocol-Version');
if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'OPTIONS') {
    http_response_code(204);
    exit;
}
header('Content-Type: application/json; charset=utf-8');
if (!\MybbMcp\Config\Settings::enabled()) {
    http_response_code(503);
    echo json_encode(['error' => 'temporarily_unavailable', 'error_description' => 'The MCP server is disabled.'], JSON_UNESCAPED_SLASHES);
    exit;
}
echo json_encode(\MybbMcp\Auth\OAuthMetadata::authorizationServer(), JSON_UNESCAPED_SLASHES);
