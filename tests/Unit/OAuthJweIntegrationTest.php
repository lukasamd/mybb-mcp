<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweTokenCodec;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthMetadata;
use MybbMcp\Auth\OAuthService;
use MybbMcp\Auth\OAuthTokenMigration;
use MybbMcp\Database\MybbDatabase;
use PHPUnit\Framework\TestCase;

final class OAuthJweIntegrationTest extends TestCase
{
    private OAuthJweMemoryDatabase $driver;
    private OAuthService $oauth;
    private JweTokenCodec $codec;
    private int $now;

    protected function setUp(): void
    {
        if (!defined('TABLE_PREFIX')) {
            define('TABLE_PREFIX', 'mybb_');
        }
        $GLOBALS['mybb'] = (object) ['settings' => [
            'bburl' => 'https://forum.example',
            'mybb_mcp_allowed_groups' => '2',
        ]];
        $this->now = time();
        $kid = str_repeat('k', 22);
        $ring = new JweKeyRing($kid, [
            $kid => ['created_at' => $this->now, 'access' => str_repeat("\x11", 32), 'refresh' => str_repeat("\x22", 32)],
        ]);
        $this->codec = new JweTokenCodec($ring, static fn (int $bytes): string => str_repeat("\x33", $bytes));
        $this->driver = new OAuthJweMemoryDatabase();
        $database = new MybbDatabase($this->driver);
        $this->oauth = new OAuthService($database, new ClientRegistry($database), $this->codec);
    }

    public function testAccessTokenIsValidatedAgainstEncryptedClaimsAndDatabaseState(): void
    {
        $issued = $this->accessToken('42');
        $this->seedActiveState($issued['token_hash']);

        $record = $this->oauth->validateAccessToken($issued['token']);

        self::assertSame(42, $record['uid']);
        self::assertGreaterThan(0, $this->driver->one('mcp_oauth_access_tokens')['last_used_at'] ?? 0);
        self::assertGreaterThan(0, $this->driver->one('mcp_oauth_clients')['last_used_at'] ?? 0);
    }

    public function testDatabaseRecordCannotBeUsedWithMismatchedAuthenticatedClaims(): void
    {
        $valid = $this->accessToken('42');
        $mismatched = $this->accessToken('7');
        self::assertSame($valid['token_hash'], $mismatched['token_hash']);
        $this->seedActiveState($valid['token_hash']);

        $this->expectException(OAuthException::class);
        $this->oauth->validateAccessToken($mismatched['token']);
    }

    public function testLegacyOpaqueTokenIsRejected(): void
    {
        $this->expectException(OAuthException::class);
        $this->oauth->validateAccessToken('mcp_at_legacy');
    }

    public function testRevocationUsesEncryptedIdentifier(): void
    {
        $issued = $this->accessToken('42');
        $this->seedActiveState($issued['token_hash']);

        $this->oauth->revoke($issued['token']);

        self::assertGreaterThan(0, $this->driver->one('mcp_oauth_access_tokens')['revoked_at'] ?? 0);
    }

    public function testNewKeyMigrationRevokesEveryActiveTokenFamily(): void
    {
        $this->driver->tables['mcp_oauth_families'] = [['revoked_at' => 0, 'revoke_reason' => '']];
        $this->driver->tables['mcp_oauth_access_tokens'] = [['revoked_at' => 0]];
        $this->driver->tables['mcp_oauth_refresh_tokens'] = [['revoked_at' => 0]];

        (new OAuthTokenMigration(new MybbDatabase($this->driver)))->invalidateForNewKey();

        self::assertSame('encryption_key_changed', $this->driver->one('mcp_oauth_families')['revoke_reason']);
        foreach (['mcp_oauth_families', 'mcp_oauth_access_tokens', 'mcp_oauth_refresh_tokens'] as $table) {
            self::assertGreaterThan(0, $this->driver->one($table)['revoked_at'] ?? 0);
        }
    }

    public function testRefreshTokenRotatesAndReuseRevokesTheFamily(): void
    {
        $kid = str_repeat('r', 22);
        $ring = new JweKeyRing($kid, [
            $kid => ['created_at' => $this->now, 'access' => str_repeat("\x44", 32), 'refresh' => str_repeat("\x55", 32)],
        ]);
        $database = new MybbDatabase($this->driver);
        $oauth = new OAuthService($database, new ClientRegistry($database), new JweTokenCodec($ring));
        $familyId = str_repeat('b', 64);
        $source = [
            'grant_id' => str_repeat('a', 64),
            'client_id' => 'client-1',
            'client_revision' => '',
            'uid' => 42,
            'scopes' => 'forum:read offline_access',
            'resource_uri' => OAuthMetadata::resource(),
        ];
        $this->seedAuthorizationState($familyId);
        $issue = new \ReflectionMethod($oauth, 'issueTokenSet');
        /** @var array<string, mixed> $initial */
        $initial = $issue->invoke($oauth, $source, $familyId);
        self::assertIsString($initial['refresh_token'] ?? null);

        $rotated = $oauth->exchange([
            'grant_type' => 'refresh_token',
            'refresh_token' => $initial['refresh_token'],
            'client_id' => 'client-1',
            'resource' => OAuthMetadata::resource(),
        ]);

        self::assertIsString($rotated['refresh_token'] ?? null);
        self::assertNotSame($initial['refresh_token'], $rotated['refresh_token']);
        self::assertCount(2, $this->driver->tables['mcp_oauth_refresh_tokens']);
        self::assertGreaterThan(0, $this->driver->tables['mcp_oauth_refresh_tokens'][0]['used_at']);

        try {
            $oauth->exchange([
                'grant_type' => 'refresh_token',
                'refresh_token' => $initial['refresh_token'],
                'client_id' => 'client-1',
                'resource' => OAuthMetadata::resource(),
            ]);
            self::fail('Refresh token reuse was accepted.');
        } catch (OAuthException) {
            self::assertSame('refresh_reuse', $this->driver->one('mcp_oauth_families')['revoke_reason']);
            self::assertGreaterThan(0, $this->driver->one('mcp_oauth_families')['revoked_at']);
        }
    }

    /** @return array{token: string, token_hash: string, claims: array<string, string|int>} */
    private function accessToken(string $subject): array
    {
        return $this->codec->issue(JweKeyRing::ACCESS, [
            'iss' => OAuthMetadata::issuer(),
            'aud' => OAuthMetadata::resource(),
            'sub' => $subject,
            'client_id' => 'client-1',
            'client_revision' => '',
            'grant_id' => str_repeat('a', 64),
            'family_id' => str_repeat('b', 64),
            'scope' => 'forum:read',
            'iat' => $this->now,
            'exp' => $this->now + 3600,
        ]);
    }

    private function seedActiveState(string $tokenHash): void
    {
        $this->driver->tables = [
            'mcp_oauth_access_tokens' => [[
                'token_hash' => $tokenHash,
                'family_id' => str_repeat('b', 64),
                'grant_id' => str_repeat('a', 64),
                'client_id' => 'client-1',
                'client_revision' => '',
                'uid' => 42,
                'scopes' => 'forum:read',
                'resource_uri' => OAuthMetadata::resource(),
                'issued_at' => $this->now,
                'expires_at' => $this->now + 3600,
                'revoked_at' => 0,
                'last_used_at' => 0,
            ]],
            'mcp_oauth_families' => [[
                'family_id' => str_repeat('b', 64),
                'client_revision' => '',
                'expires_at' => $this->now + 3600,
                'revoked_at' => 0,
            ]],
            'mcp_oauth_grants' => [[
                'grant_id' => str_repeat('a', 64),
                'client_revision' => '',
                'revoked_at' => 0,
            ]],
            'mcp_oauth_clients' => [[
                'client_id' => 'client-1',
                'client_name' => 'Test client',
                'redirect_uris' => '["https://client.example/callback"]',
                'requested_scopes' => 'forum:read',
                'revoked_at' => 0,
                'last_used_at' => 0,
            ]],
            'users' => [['uid' => 42, 'usergroup' => 2, 'additionalgroups' => '']],
        ];
    }

    private function seedAuthorizationState(string $familyId): void
    {
        $this->driver->tables = [
            'mcp_oauth_families' => [[
                'family_id' => $familyId,
                'grant_id' => str_repeat('a', 64),
                'client_id' => 'client-1',
                'client_revision' => '',
                'uid' => 42,
                'resource_uri' => OAuthMetadata::resource(),
                'created_at' => $this->now,
                'expires_at' => $this->now + 7200,
                'revoked_at' => 0,
                'revoke_reason' => '',
            ]],
            'mcp_oauth_grants' => [[
                'grant_id' => str_repeat('a', 64),
                'client_id' => 'client-1',
                'client_revision' => '',
                'uid' => 42,
                'revoked_at' => 0,
            ]],
            'mcp_oauth_clients' => [[
                'client_id' => 'client-1',
                'client_name' => 'Test client',
                'redirect_uris' => '["https://client.example/callback"]',
                'requested_scopes' => 'forum:read offline_access',
                'revoked_at' => 0,
                'last_used_at' => 0,
            ]],
            'users' => [['uid' => 42, 'usergroup' => 2, 'additionalgroups' => '']],
        ];
    }
}

final class OAuthJweMemoryQuery
{
    /** @param list<array<string, mixed>> $rows */
    public function __construct(public array $rows, public int $offset = 0)
    {
    }
}

final class OAuthJweMemoryDatabase
{
    public string $type = 'mysqli';

    /** @var array<string, list<array<string, mixed>>> */
    public array $tables = [];

    private int $affected = 0;

    public function write_query(string $sql): bool
    {
        if (preg_match('/^INSERT INTO mybb_(mcp_[a-z_]+) \(([^)]+)\) VALUES \((.*)\)$/s', $sql, $matches) !== 1) {
            throw new \RuntimeException('Unexpected SQL in OAuth JWE test: '.$sql);
        }
        $columns = explode(',', $matches[2]);
        $rawValues = str_getcsv($matches[3], ',', "'", '\\');
        $values = array_map(static function (?string $value): string|int|null {
            if ($value === null || strtoupper($value) === 'NULL') {
                return null;
            }

            return preg_match('/^-?\d+$/D', $value) === 1 ? (int) $value : $value;
        }, $rawValues);
        /** @var array<string, mixed> $row */
        $row = array_combine($columns, $values);
        $this->tables[$matches[1]][] = $row;
        $this->affected = 1;

        return true;
    }

    /** @param array<string, mixed> $options */
    public function simple_select(string $table, string $fields = '*', string $where = '', array $options = []): OAuthJweMemoryQuery
    {
        $table = explode(' ', $table, 2)[0];
        $rows = array_values(array_filter($this->tables[$table] ?? [], fn (array $row): bool => $this->matches($row, $where)));
        if (($options['limit'] ?? 0) > 0) {
            $rows = array_slice($rows, 0, (int) $options['limit']);
        }

        return new OAuthJweMemoryQuery($rows);
    }

    /** @return array<string, mixed>|false */
    public function fetch_array(OAuthJweMemoryQuery $query): array|false
    {
        return $query->rows[$query->offset++] ?? false;
    }

    /** @param array<string, mixed> $data */
    public function update_query(string $table, array $data, string $where): bool
    {
        $this->affected = 0;
        foreach ($this->tables[$table] ?? [] as $index => $row) {
            if ($this->matches($row, $where)) {
                $this->tables[$table][$index] = array_replace($row, $data);
                ++$this->affected;
            }
        }

        return true;
    }

    public function affected_rows(): int
    {
        return $this->affected;
    }

    public function escape_string(string $value): string
    {
        return str_replace(["\\", "'"], ["\\\\", "\\'"], $value);
    }

    /** @return array<string, mixed> */
    public function one(string $table): array
    {
        return $this->tables[$table][0] ?? [];
    }

    /** @param array<string, mixed> $row */
    private function matches(array $row, string $where): bool
    {
        if ($where === '') {
            return true;
        }
        foreach (preg_split('/\s+AND\s+/i', $where) ?: [] as $condition) {
            if (preg_match('/^(?:[a-z_]+\.)?([a-z_]+)\s*=\s*(?:\'([^\']*)\'|(\d+))$/', trim($condition), $match, PREG_UNMATCHED_AS_NULL) !== 1) {
                continue;
            }
            $expected = $match[2] !== null ? str_replace("\\'", "'", $match[2]) : (int) ($match[3] ?? '0');
            if (($row[$match[1]] ?? null) !== $expected) {
                return false;
            }
        }

        return true;
    }
}
