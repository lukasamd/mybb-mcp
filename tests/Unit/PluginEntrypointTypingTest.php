<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use PHPUnit\Framework\TestCase;

final class PluginEntrypointTypingTest extends TestCase
{
    public function testLegacyCallbacksExposePredictableSignatures(): void
    {
        if (!defined('IN_MYBB')) {
            define('IN_MYBB', 1);
        }
        $GLOBALS['plugins'] = new class {
            public function add_hook(string $hook, string $callback): void
            {
            }
        };
        $plugins = $GLOBALS['plugins'];
        require_once __DIR__.'/../../Upload/inc/plugins/mybb_mcp.php';
        require_once __DIR__.'/../../Upload/inc/tasks/mybb_mcp_cleanup.php';

        self::assertSame('array', (string) (new \ReflectionFunction('mybb_mcp_info'))->getReturnType());
        self::assertSame('bool', (string) (new \ReflectionFunction('mybb_mcp_is_installed'))->getReturnType());
        self::assertSame('void', (string) (new \ReflectionFunction('mybb_mcp_install'))->getReturnType());
        self::assertSame('void', (string) (new \ReflectionFunction('mybb_mcp_require_runtime'))->getReturnType());

        $prepareEncryption = new \ReflectionFunction('mybb_mcp_prepare_token_encryption');
        self::assertSame(\MybbMcp\Database\MybbDatabase::class, (string) $prepareEncryption->getParameters()[0]->getType());
        self::assertSame('void', (string) $prepareEncryption->getReturnType());

        $installTask = new \ReflectionFunction('mybb_mcp_install_task');
        self::assertSame('bool', (string) $installTask->getParameters()[0]->getType());
        self::assertSame('void', (string) $installTask->getReturnType());

        $cleanupTask = new \ReflectionFunction('task_mybb_mcp_cleanup');
        self::assertSame('array', (string) $cleanupTask->getParameters()[0]->getType());
        self::assertSame('void', (string) $cleanupTask->getReturnType());

        $definitions = mybb_mcp_setting_definitions();
        self::assertNotEmpty(array_filter($definitions, static fn (array $setting): bool => $setting['name'] === 'mybb_mcp_tool_search_threads'));
        $allowedGroups = array_values(array_filter($definitions, static fn (array $setting): bool => $setting['name'] === 'mybb_mcp_allowed_groups'));
        self::assertSame('groupselect', $allowedGroups[0]['optionscode']);
        $cimdEnabled = array_values(array_filter($definitions, static fn (array $setting): bool => $setting['name'] === 'mybb_mcp_cimd_enabled'));
        self::assertSame('1', $cimdEnabled[0]['value']);
        self::assertSame(range(1, count($definitions)), array_column($definitions, 'disporder'));
    }
}
