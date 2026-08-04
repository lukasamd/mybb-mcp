<?php

declare(strict_types=1);

define('IN_MYBB', 1);
define('THIS_SCRIPT', 'mcp-oauth.php');
require_once __DIR__.'/global.php';
require_once __DIR__.'/inc/plugins/mybb_mcp/bootstrap.php';

(new \MybbMcp\Web\OAuthController())->handle();
