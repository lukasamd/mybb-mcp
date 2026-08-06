<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\InvalidJweToken;
use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweTokenCodec;
use MybbMcp\Support\Base64Url;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class JweTokenCodecTest extends TestCase
{
    private JweTokenCodec $codec;

    protected function setUp(): void
    {
        $this->codec = new JweTokenCodec(self::keyRing(), static fn (int $bytes): string => str_repeat("\x7f", $bytes));
    }

    public function testAccessAndRefreshTokensRoundTripWithSeparateTypes(): void
    {
        $claims = self::claims();
        $access = $this->codec->issue(JweKeyRing::ACCESS, $claims);
        $refresh = $this->codec->issue(JweKeyRing::REFRESH, $claims);

        self::assertCount(5, explode('.', $access['token']));
        self::assertSame('', explode('.', $access['token'])[1]);
        $decoded = $this->codec->decode($access['token'], JweKeyRing::ACCESS);
        self::assertSame(1, $decoded['v']);
        unset($decoded['v'], $decoded['jti']);
        self::assertSame($claims, $decoded);
        self::assertSame(hash('sha256', Base64Url::encode(str_repeat("\x7f", 32))), $access['token_hash']);
        self::assertNotSame($access['token'], $refresh['token']);

        $this->expectException(InvalidJweToken::class);
        $this->codec->decode($refresh['token'], JweKeyRing::ACCESS);
    }

    /** @return iterable<string, array{0: string}> */
    public static function malformedTokens(): iterable
    {
        yield 'empty' => [''];
        yield 'opaque legacy token' => ['mcp_at_abc'];
        yield 'too few segments' => ['a.b.c.d'];
        yield 'non-empty encrypted key' => ['a.b.c.d.e'];
        yield 'oversized' => [str_repeat('a', JweTokenCodec::MAX_TOKEN_BYTES + 1)];
    }

    #[DataProvider('malformedTokens')]
    public function testMalformedTokensAreRejected(string $token): void
    {
        $this->expectException(InvalidJweToken::class);
        $this->codec->decode($token, JweKeyRing::ACCESS);
    }

    public function testCiphertextTamperingIsRejected(): void
    {
        $issued = $this->codec->issue(JweKeyRing::ACCESS, self::claims());
        $segments = explode('.', $issued['token']);
        $ciphertext = $segments[3];
        $ciphertext[0] = $ciphertext[0] === 'A' ? 'B' : 'A';
        $segments[3] = $ciphertext;

        $this->expectException(InvalidJweToken::class);
        $this->codec->decode(implode('.', $segments), JweKeyRing::ACCESS);
    }

    public function testDecryptsKnownA256GcmCompactFixture(): void
    {
        $token = 'eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoia2tra2tra2tra2tra2tra2tra2trayIsInR5cCI6Im15YmItbWNwLWF0K2p3ZSJ9..AgICAgICAgICAgIC.fPS_a3Bm7d-5uNXqZoWD8-P0kK6q8MwwnMahujm6NT42Pl92LC7irgZvE6jeZh066zSfluYbnGeKYZ-QDlE--RWD9MCc6HYGHiAhlZZ5C1VkBXlc.LUIFozs3Hs5_AooDSnz_lA';

        $claims = $this->codec->decode($token, JweKeyRing::ACCESS);

        self::assertSame(1, $claims['v']);
        self::assertSame(str_repeat('A', 43), $claims['jti']);
        self::assertSame('known-vector', $claims['message']);
    }

    public function testEncryptsKnownA256GcmCompactFixture(): void
    {
        $codec = new JweTokenCodec(
            self::keyRing(),
            static fn (int $bytes): string => $bytes === 32 ? str_repeat("\0", 32) : str_repeat("\x02", $bytes),
        );

        $issued = $codec->issue(JweKeyRing::ACCESS, ['message' => 'known-vector']);

        self::assertSame(
            'eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoia2tra2tra2tra2tra2tra2tra2trayIsInR5cCI6Im15YmItbWNwLWF0K2p3ZSJ9..AgICAgICAgICAgIC.fPS_a3Bm7d-5uNXqZoWD8-P0kK6q8MwwnMahujm6NT42Pl92LC7irgZvE6jeZh066zSfluYbnGeKYZ-QDlE--RWD9MCc6HYGHiAhlZZ5C1VkBXlc.LUIFozs3Hs5_AooDSnz_lA',
            $issued['token'],
        );
    }

    public function testUnexpectedProtectedHeaderIsRejectedBeforeDecryption(): void
    {
        $issued = $this->codec->issue(JweKeyRing::ACCESS, self::claims());
        $segments = explode('.', $issued['token']);
        $header = json_decode((string) Base64Url::decode($segments[0]), true, 4, JSON_THROW_ON_ERROR);
        self::assertIsArray($header);
        $header['zip'] = 'DEF';
        $segments[0] = Base64Url::encode(json_encode($header, JSON_THROW_ON_ERROR));

        $this->expectException(InvalidJweToken::class);
        $this->codec->decode(implode('.', $segments), JweKeyRing::ACCESS);
    }

    /** @return array<string, string|int> */
    private static function claims(): array
    {
        return [
            'iss' => 'https://forum.example/mcp-oauth.php',
            'aud' => 'https://forum.example/mcp.php',
            'sub' => '42',
            'client_id' => 'client',
            'client_revision' => '',
            'grant_id' => str_repeat('a', 64),
            'family_id' => str_repeat('b', 64),
            'scope' => 'forum:read offline_access',
            'iat' => 1700000000,
            'exp' => 1700003600,
        ];
    }

    private static function keyRing(): JweKeyRing
    {
        $kid = str_repeat('k', 22);

        return new JweKeyRing($kid, [
            $kid => ['created_at' => 1700000000, 'access' => str_repeat("\x01", 32), 'refresh' => str_repeat("\x02", 32)],
        ]);
    }
}
