<?php

declare(strict_types=1);

define('IN_MYBB', 1);
define('THIS_SCRIPT', 'mcp-oauth.php');
$action = isset($_GET['action']) && is_string($_GET['action']) ? $_GET['action'] : '';
if ($action === 'authorize') {
    require_once __DIR__.'/global.php';
} else {
    define('NO_ONLINE', 1);
    require_once __DIR__.'/inc/init.php';
}
require_once __DIR__.'/inc/plugins/mybb_mcp/bootstrap.php';

(new \MybbMcp\Web\OAuthController())->handle();
