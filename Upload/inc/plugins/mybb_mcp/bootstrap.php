<?php

declare(strict_types=1);

if (!defined('IN_MYBB')) {
    http_response_code(403);
    exit;
}

$pluginAutoloader = static function (string $class): void {
    $prefix = 'MybbMcp\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $relative = substr($class, strlen($prefix));
    if ($relative === '' || preg_match('/^[A-Za-z0-9_\\\\]+$/', $relative) !== 1) {
        return;
    }
    $file = __DIR__.'/src/'.str_replace('\\', '/', $relative).'.php';
    if (is_file($file)) {
        require_once $file;
    }
};
spl_autoload_register($pluginAutoloader, true, true);

$autoloadCandidates = [
    __DIR__.'/vendor/autoload.php',
    dirname(__DIR__, 4).'/vendor/autoload.php',
];

foreach ($autoloadCandidates as $autoloadFile) {
    if (is_file($autoloadFile)) {
        require_once $autoloadFile;
        spl_autoload_unregister($pluginAutoloader);
        spl_autoload_register($pluginAutoloader, true, true);
        return;
    }
}

throw new RuntimeException('MyBB MCP dependencies are missing. Install the release package or run Composer.');
