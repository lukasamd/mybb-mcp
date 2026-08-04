<?php

declare(strict_types=1);

define('IN_MYBB', 1);
define('THIS_SCRIPT', 'mcp-public.php');
define('NO_ONLINE', 1);
require_once __DIR__.'/inc/init.php';
require_once __DIR__.'/inc/plugins/mybb_mcp/bootstrap.php';

(new \MybbMcp\Mcp\Endpoint())->run(true);
