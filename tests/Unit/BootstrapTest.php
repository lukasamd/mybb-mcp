<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use PHPUnit\Framework\TestCase;

final class BootstrapTest extends TestCase
{
    public function testPluginClassesLoadFromTheirReleaseRelativeLocation(): void
    {
        if (!defined('IN_MYBB')) {
            define('IN_MYBB', 1);
        }
        require_once __DIR__.'/../../Upload/inc/plugins/mybb_mcp/bootstrap.php';

        self::assertTrue(class_exists(\MybbMcp\Database\SchemaInstaller::class));
        self::assertTrue(class_exists(\Mcp\Server::class));
    }
}
