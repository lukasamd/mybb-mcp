<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\InvalidJweToken;
use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweKeyStore;
use MybbMcp\Auth\JweTokenCodec;
use PHPUnit\Framework\TestCase;

final class JweKeyRotationTest extends TestCase
{
    private string $tempDir;

    protected function setUp(): void
    {
        $this->tempDir = sys_get_temp_dir().'/mybb-mcp-rot-'.bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        if (is_dir($this->tempDir)) {
            foreach (scandir($this->tempDir) ?: [] as $entry) {
                if ($entry !== '.' && $entry !== '..') {
                    @unlink($this->tempDir.'/'.$entry);
                }
            }
            @rmdir($this->tempDir);
        }
    }

    public function testZeroDowntimeRotationAndPruning(): void
    {
        $store = new JweKeyStore($this->tempDir, true);
        self::assertFalse($store->status()['exists']);

        self::assertTrue($store->ensure());
        $initialStatus = $store->status();
        self::assertTrue($initialStatus['exists']);
        self::assertTrue($initialStatus['valid']);
        self::assertSame(1, $initialStatus['key_count']);
        $firstKid = (string) $initialStatus['active_kid'];

        $oldToken = (new JweTokenCodec($store->load()))->issue(JweKeyRing::ACCESS, ['sub' => '42']);

        $newKid = $store->rotate();
        self::assertNotSame($firstKid, $newKid);
        $rotatedStatus = $store->status();
        self::assertSame($newKid, $rotatedStatus['active_kid']);
        self::assertSame(2, $rotatedStatus['key_count']);

        // Both old and newly issued tokens decode cleanly after rotation.
        $rotatedCodec = new JweTokenCodec($store->load());
        $decodedOld = $rotatedCodec->decode($oldToken['token'], JweKeyRing::ACCESS);
        self::assertSame('42', $decodedOld['sub']);

        $newToken = $rotatedCodec->issue(JweKeyRing::ACCESS, ['sub' => '99']);
        $decodedNew = $rotatedCodec->decode($newToken['token'], JweKeyRing::ACCESS);
        self::assertSame('99', $decodedNew['sub']);

        // Pruning with a cutoff in the past keeps recent retired key.
        self::assertSame(0, $store->pruneRetired(time() - 3600));
        // Pruning with a cutoff in the future removes retired key but keeps active key.
        self::assertSame(1, $store->pruneRetired(time() + 3600));
        self::assertSame(1, $store->status()['key_count']);
        self::assertSame($newKid, $store->status()['active_kid']);

        $prunedCodec = new JweTokenCodec($store->load());
        self::assertSame('99', $prunedCodec->decode($newToken['token'], JweKeyRing::ACCESS)['sub']);

        $this->expectException(InvalidJweToken::class);
        $prunedCodec->decode($oldToken['token'], JweKeyRing::ACCESS);
    }
}
