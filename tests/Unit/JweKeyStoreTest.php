<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\JweKeyException;
use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweKeyStore;
use PHPUnit\Framework\TestCase;

final class JweKeyStoreTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        $this->directory = sys_get_temp_dir().'/mybb-mcp-key-test-'.bin2hex(random_bytes(8));
    }

    protected function tearDown(): void
    {
        if (!is_dir($this->directory)) {
            return;
        }
        foreach (scandir($this->directory) ?: [] as $name) {
            if ($name !== '.' && $name !== '..') {
                @unlink($this->directory.'/'.$name);
            }
        }
        @rmdir($this->directory);
    }

    public function testCreationIsPersistentIdempotentAndWebGuarded(): void
    {
        $store = new JweKeyStore($this->directory, true);

        self::assertTrue($store->ensure());
        $first = $store->load();
        self::assertFalse($store->ensure());
        $second = $store->load();

        self::assertSame($first->activeKid(), $second->activeKid());
        self::assertSame($first->activeKey(JweKeyRing::ACCESS), $second->activeKey(JweKeyRing::ACCESS));
        self::assertNotSame($first->activeKey(JweKeyRing::ACCESS), $first->activeKey(JweKeyRing::REFRESH));
        self::assertFileExists($this->directory.'/.htaccess');
        self::assertFileExists($this->directory.'/web.config');
        self::assertFileExists($this->directory.'/index.html');
        self::assertStringStartsWith("<?php\nhttp_response_code(404);\nexit;\n__halt_compiler();\n", (string) file_get_contents($store->path()));
        if (PHP_OS_FAMILY !== 'Windows') {
            self::assertSame(0, fileperms($store->path()) & 0077);
        }
    }

    public function testCorruptExistingKeyringIsNeverReplaced(): void
    {
        mkdir($this->directory, 0700, true);
        $path = $this->directory.'/jwe-keyring.php';
        file_put_contents($path, 'corrupt');
        $before = file_get_contents($path);

        try {
            (new JweKeyStore($this->directory))->ensure();
            self::fail('A corrupt keyring was accepted.');
        } catch (JweKeyException) {
            self::assertSame($before, file_get_contents($path));
        }
    }
}
