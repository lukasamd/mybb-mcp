<?php

declare(strict_types=1);

define('IN_MYBB', 1);
define('THIS_SCRIPT', '.well-known/oauth-authorization-server');
require_once dirname(__DIR__, 2).'/global.php';
require_once MYBB_ROOT.'inc/plugins/mybb_mcp/bootstrap.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
echo json_encode(\MybbMcp\Auth\OAuthMetadata::authorizationServer(), JSON_UNESCAPED_SLASHES);
