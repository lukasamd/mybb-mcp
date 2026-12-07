<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\ClientIdentifierUrl;
use MybbMcp\Auth\Cimd\DocumentFetcher;
use MybbMcp\Auth\Cimd\DocumentFetchResult;
use MybbMcp\Auth\CimdClientResolver;
use MybbMcp\Auth\ClientMetadataValidator;
use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthMetadata;
use MybbMcp\Auth\OAuthService;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\RateLimiter;
use PHPUnit\Framework\TestCase;

final class CimdClientResolverTest extends TestCase
{
    private CimdMemoryDatabase $driver;
    private CimdStubFetcher $fetcher;
    private CimdClientResolver $resolver;

    protected function setUp(): void
    {
        if (!defined('TABLE_PREFIX')) {
            define('TABLE_PREFIX', 'mybb_');
        }
        $GLOBALS['mybb'] = (object) ['settings' => [
            'mybb_mcp_cimd_enabled' => '1',
            'mybb_mcp_cimd_allowed_hosts' => '',
            'mybb_mcp_cimd_fetch_limit' => '10',
            'bburl' => 'https://forum.example',
        ]];
        $this->driver = new CimdMemoryDatabase();
        $this->fetcher = new CimdStubFetcher();
        $database = new MybbDatabase($this->driver);
        $this->resolver = new CimdClientResolver($database, $this->fetcher, new RateLimiter($database));
    }

    public function testDiscoveryPersistsInternalIdentityAndUsesFreshCache(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $this->fetcher->document = self::document($url, 'https://client.example/callback');

        $first = $this->resolver->resolveForAuthorization($url, '192.0.2.10');
        $second = $this->resolver->resolveForAuthorization($url, '192.0.2.10');

        self::assertNotNull($first);
        self::assertNotNull($second);
        self::assertSame(CimdClientResolver::keyFor($url), $first->key);
        self::assertSame($url, $first->protocolId);
        self::assertTrue($first->cimd);
        self::assertSame(1, $this->fetcher->calls);
        self::assertSame($url, $this->driver->one('mcp_oauth_cimd_clients')['client_id_url'] ?? null);
        self::assertSame($first->key, $this->driver->one('mcp_oauth_clients')['client_id'] ?? null);
    }

    public function testRevokedMirrorIsATombstoneAndPreventsAnotherFetch(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $this->fetcher->document = self::document($url, 'https://client.example/callback');
        $client = $this->resolver->resolveForAuthorization($url, '198.51.100.8');
        self::assertNotNull($client);
        $this->driver->tables['mcp_oauth_clients'][0]['revoked_at'] = time();
        $this->driver->tables['mcp_oauth_cimd_clients'][0]['expires_at'] = 0;

        self::assertNull($this->resolver->resolveForAuthorization($url, '198.51.100.8'));
        self::assertSame(1, $this->fetcher->calls);
    }

    public function testSecurityMetadataChangeInvalidatesAllOutstandingStateBeforePublishingCache(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $this->fetcher->document = self::document($url, 'https://client.example/first');
        $client = $this->resolver->resolveForAuthorization($url, '203.0.113.4');
        self::assertNotNull($client);
        $key = $client->key;
        $revision = $client->revision;
        $this->driver->tables['mcp_oauth_requests'][] = ['client_id' => $key, 'client_revision' => $revision, 'used_at' => 0];
        $this->driver->tables['mcp_oauth_codes'][] = ['client_id' => $key, 'client_revision' => $revision, 'consumed_at' => 0];
        $this->driver->tables['mcp_oauth_grants'][] = ['client_id' => $key, 'client_revision' => $revision, 'revoked_at' => 0];
        $this->driver->tables['mcp_oauth_families'][] = ['client_id' => $key, 'client_revision' => $revision, 'revoked_at' => 0, 'revoke_reason' => ''];
        $this->driver->tables['mcp_oauth_access_tokens'][] = ['client_id' => $key, 'client_revision' => $revision, 'revoked_at' => 0];
        $this->driver->tables['mcp_oauth_refresh_tokens'][] = ['client_id' => $key, 'client_revision' => $revision, 'revoked_at' => 0];
        $this->driver->tables['mcp_oauth_cimd_clients'][0]['expires_at'] = 0;
        $this->fetcher->document = self::document($url, 'https://client.example/second');

        $updated = $this->resolver->resolveForAuthorization($url, '203.0.113.4');

        self::assertNotNull($updated);
        self::assertSame(['https://client.example/second'], $updated->redirectUris);
        self::assertGreaterThan(0, $this->driver->one('mcp_oauth_requests')['used_at'] ?? 0);
        self::assertGreaterThan(0, $this->driver->one('mcp_oauth_codes')['consumed_at'] ?? 0);
        foreach (['mcp_oauth_grants', 'mcp_oauth_families', 'mcp_oauth_access_tokens', 'mcp_oauth_refresh_tokens'] as $table) {
            self::assertGreaterThan(0, $this->driver->one($table)['revoked_at'] ?? 0);
        }
        self::assertSame('metadata_changed', $this->driver->one('mcp_oauth_families')['revoke_reason'] ?? null);
    }

    public function testRequestInsertedAfterInvalidationCannotUseStaleMetadataRevision(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $this->fetcher->document = self::document($url, 'https://client.example/first');
        $database = new MybbDatabase($this->driver);
        $registry = new ClientRegistry($database, new ClientMetadataValidator(), $this->resolver);
        $oauth = new OAuthService($database, $registry);
        $requestToken = $oauth->createPendingRequest([
            'response_type' => 'code',
            'client_id' => $url,
            'redirect_uri' => 'https://client.example/first',
            'resource' => OAuthMetadata::resource(),
            'state' => 'opaque-state',
            'code_challenge' => str_repeat('A', 43),
            'code_challenge_method' => 'S256',
            'scope' => 'forum:read',
        ], '192.0.2.20');
        $oldRevision = (string) ($this->driver->one('mcp_oauth_requests')['client_revision'] ?? '');

        $this->driver->tables['mcp_oauth_cimd_clients'][0]['expires_at'] = 0;
        $this->fetcher->document = self::document($url, 'https://client.example/second');
        self::assertNotNull($this->resolver->resolveForAuthorization($url, '192.0.2.20'));

        // Model the precise race: the stale request lands immediately after
        // invalidation and therefore still has used_at=0.
        $this->driver->tables['mcp_oauth_requests'][0]['used_at'] = 0;
        $currentRevision = $this->driver->one('mcp_oauth_cimd_clients')['metadata_hash'] ?? null;
        self::assertNotSame($oldRevision, $currentRevision, 'old='.$oldRevision.' current='.(string) $currentRevision);
        $this->expectException(OAuthException::class);

        $oauth->pendingRequest($requestToken);
    }

    public function testPendingRevisionBarrierFailsClosedAndRecoversAfterInterruptedRefresh(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $this->fetcher->document = self::document($url, 'https://client.example/callback');
        $client = $this->resolver->resolveForAuthorization($url, '192.0.2.30');
        self::assertNotNull($client);

        $this->driver->tables['mcp_oauth_cimd_clients'][0]['pending_metadata_hash'] = str_repeat('f', 64);
        self::assertNull($this->resolver->findByInternalKey($client->key));
        self::assertNull($this->resolver->resolveStoredProtocolId($url));

        $recovered = $this->resolver->resolveForAuthorization($url, '192.0.2.30');
        self::assertNotNull($recovered);
        self::assertSame('', $this->driver->one('mcp_oauth_cimd_clients')['pending_metadata_hash'] ?? null);
        self::assertSame(2, $this->fetcher->calls);
    }

    public function testPresentationOnlyChangeKeepsSecurityRevisionAndOutstandingState(): void
    {
        $url = 'https://client.example/oauth/client.json';
        $redirect = 'https://client.example/callback';
        $this->fetcher->document = self::document($url, $redirect, 'First name');
        $client = $this->resolver->resolveForAuthorization($url, '192.0.2.40');
        self::assertNotNull($client);
        $revision = $client->revision;
        $this->driver->tables['mcp_oauth_requests'][] = ['client_id' => $client->key, 'used_at' => 0];
        $this->driver->tables['mcp_oauth_cimd_clients'][0]['expires_at'] = 0;
        $this->fetcher->document = self::document($url, $redirect, 'Second name');

        $updated = $this->resolver->resolveForAuthorization($url, '192.0.2.40');

        self::assertNotNull($updated);
        self::assertSame('Second name', $updated->name);
        self::assertSame($revision, $updated->revision);
        self::assertSame(0, $this->driver->one('mcp_oauth_requests')['used_at'] ?? null);
    }

    private static function document(string $url, string $redirect, string $name = 'CIMD test client'): string
    {
        return json_encode([
            'client_id' => $url,
            'client_name' => $name,
            'redirect_uris' => [$redirect],
            'token_endpoint_auth_method' => 'none',
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
            'scope' => 'forum:read',
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }
}

final class CimdStubFetcher implements DocumentFetcher
{
    public string $document = '';
    public int $calls = 0;

    public function fetch(ClientIdentifierUrl $url): DocumentFetchResult
    {
        ++$this->calls;

        return new DocumentFetchResult(200, $this->document, 'application/json', ['cache-control' => 'max-age=3600']);
    }
}

final class CimdMemoryQuery
{
    /** @param list<array<string, mixed>> $rows */
    public function __construct(public array $rows, public int $offset = 0)
    {
    }
}

final class CimdMemoryDatabase
{
    public string $type = 'mysqli';

    /** @var array<string, list<array<string, mixed>>> */
    public array $tables = [];

    private int $affected = 0;

    /** @param array<string, mixed> $options */
    public function simple_select(string $table, string $fields = '*', string $where = '', array $options = []): CimdMemoryQuery
    {
        $table = explode(' ', $table, 2)[0];
        $rows = array_values(array_filter($this->tables[$table] ?? [], fn (array $row): bool => $this->matches($row, $where)));
        if (($options['limit'] ?? 0) > 0) {
            $rows = array_slice($rows, 0, (int) $options['limit']);
        }

        return new CimdMemoryQuery($rows);
    }

    /** @return array<string, mixed>|false */
    public function fetch_array(CimdMemoryQuery $query): array|false
    {
        return $query->rows[$query->offset++] ?? false;
    }

    public function table_exists(string $table): bool
    {
        return isset($this->tables[$table]);
    }

    public function write_query(string $sql): bool
    {
        if (preg_match('/^UPDATE mybb_(mcp_[a-z_]+) SET request_count=request_count\+1 WHERE (.+)$/s', $sql, $updateMatches) === 1) {
            $table = $updateMatches[1];
            $where = $updateMatches[2];
            $this->affected = 0;
            foreach ($this->tables[$table] ?? [] as $index => $row) {
                if ($this->matches($row, $where)) {
                    $this->tables[$table][$index]['request_count'] = (int) ($row['request_count'] ?? 0) + 1;
                    ++$this->affected;
                }
            }

            return true;
        }
        if (preg_match('/^INSERT(?: IGNORE)? INTO mybb_(mcp_[a-z_]+) \(([^)]+)\) VALUES \((.*)\)$/s', $sql, $matches) !== 1) {
            throw new \RuntimeException('Unexpected SQL in CIMD test: '.$sql);
        }
        $table = $matches[1];
        $columns = explode(',', $matches[2]);
        $rawValues = str_getcsv($matches[3], ',', "'", '\\');
        $values = array_map(static function (?string $value): string|int|null {
            if ($value === null) {
                return null;
            }
            if (strtoupper($value) === 'NULL') {
                return null;
            }

            return preg_match('/^-?\d+$/D', $value) === 1 ? (int) $value : $value;
        }, $rawValues);
        /** @var array<string, mixed> $row */
        $row = array_combine($columns, $values);
        $primary = [
            'mcp_oauth_cimd_clients' => 'client_key',
            'mcp_oauth_clients' => 'client_id',
            'mcp_rate_limits' => 'bucket_hash',
        ][$table] ?? '';
        if ($primary !== '' && $this->findIndex($table, $primary, (string) $row[$primary]) !== null) {
            $this->affected = 0;

            return true;
        }
        $this->tables[$table][] = $row;
        $this->affected = 1;

        return true;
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
            $quoted = $match[2] ?? null;
            $expected = $quoted !== null ? str_replace("\\'", "'", $quoted) : (int) ($match[3] ?? '0');
            if (($row[$match[1]] ?? null) !== $expected) {
                return false;
            }
        }

        return true;
    }

    private function findIndex(string $table, string $column, string $value): ?int
    {
        foreach ($this->tables[$table] ?? [] as $index => $row) {
            if ((string) ($row[$column] ?? '') === $value) {
                return $index;
            }
        }

        return null;
    }
}
