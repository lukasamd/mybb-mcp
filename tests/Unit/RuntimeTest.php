<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use Mcp\Exception\ToolCallException;
use MybbMcp\Auth\UserContext;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Database\SchemaInstaller;
use MybbMcp\Mcp\MybbSessionStore;
use MybbMcp\Runtime\AccessDenied;
use MybbMcp\Runtime\AuditLogger;
use MybbMcp\Runtime\IdempotencyStore;
use MybbMcp\Runtime\IdentityLoader;
use MybbMcp\Runtime\RateLimiter;
use MybbMcp\Tests\Support\MybbTestState;
use MybbMcp\Tests\Support\SqliteMybbDriver;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Uid\Uuid;

require_once dirname(__DIR__).'/Support/MybbRuntimeStubs.php';

final class RuntimeTest extends TestCase
{
    private SqliteMybbDriver $driver;
    private MybbDatabase $database;

    protected function setUp(): void
    {
        MybbTestState::reset();
        $this->driver = new SqliteMybbDriver();
        $this->database = new MybbDatabase($this->driver);
        $GLOBALS['db'] = $this->driver;
        (new SchemaInstaller($this->database))->install();
    }

    public function testRateLimiterEnforcesAtomicLimitAndReturnsAccurateRetryAfter(): void
    {
        $limiter = new RateLimiter($this->database);

        for ($i = 0; $i < 5; ++$i) {
            $result = $limiter->consumeWithRetryAfter('bucket-a', 5, 60);
            self::assertTrue($result['allowed']);
            self::assertSame(0, $result['retry_after']);
        }

        $blocked = $limiter->consumeWithRetryAfter('bucket-a', 5, 60);
        self::assertFalse($blocked['allowed']);
        self::assertGreaterThanOrEqual(1, $blocked['retry_after']);
        self::assertLessThanOrEqual(60, $blocked['retry_after']);
    }

    public function testRateLimiterResetsWhenWindowAdvances(): void
    {
        $limiter = new RateLimiter($this->database);
        self::assertTrue($limiter->consume('bucket-roll', 1, 60));
        self::assertFalse($limiter->consume('bucket-roll', 1, 60));

        // Push stored window_start back by one window.
        $this->driver->write_query('UPDATE '.TABLE_PREFIX.'mcp_rate_limits SET window_start=window_start-60');
        self::assertTrue($limiter->consume('bucket-roll', 1, 60));
    }

    public function testIdempotencyStoreReplaysMatchingPayloadAndRejectsMismatchedArguments(): void
    {
        $store = new IdempotencyStore($this->database);
        $calls = 0;
        $fp1 = IdempotencyStore::fingerprint(['thread_id' => 1, 'message' => 'hello']);
        $fp2 = IdempotencyStore::fingerprint(['thread_id' => 1, 'message' => 'different']);

        $first = $store->executeWithStatus(10, 'create_post', 'key-12345678', function () use (&$calls): array {
            ++$calls;

            return ['post_id' => 99];
        }, $fp1);
        self::assertFalse($first['replayed']);
        self::assertSame(['post_id' => 99], $first['result']);

        $second = $store->executeWithStatus(10, 'create_post', 'key-12345678', function () use (&$calls): array {
            ++$calls;

            return ['post_id' => 100];
        }, $fp1);
        self::assertTrue($second['replayed']);
        self::assertSame(['post_id' => 99], $second['result']);
        self::assertSame(1, $calls);

        $this->expectException(ToolCallException::class);
        $this->expectExceptionMessage('different request arguments');
        $store->executeWithStatus(10, 'create_post', 'key-12345678', static fn (): array => ['post_id' => 101], $fp2);
    }

    public function testIdempotencyStoreRecoversExpiredInProgressLock(): void
    {
        $store = new IdempotencyStore($this->database);
        $key = 'stuck-key-12345';
        $hash = hash('sha256', "10\0create_post\0".$key);
        $this->database->insert('idempotency', [
            'key_hash' => $hash,
            'uid' => 10,
            'tool_name' => 'create_post',
            'request_hash' => '',
            'result_json' => '',
            'created_at' => TIME_NOW - 300,
            'expires_at' => TIME_NOW - 10,
        ]);

        $outcome = $store->executeWithStatus(10, 'create_post', $key, static fn (): array => ['post_id' => 555]);
        self::assertFalse($outcome['replayed']);
        self::assertSame(['post_id' => 555], $outcome['result']);
    }

    public function testAuditLoggerUsesKeyedHmacForIpHash(): void
    {
        MybbTestState::$ip = '198.51.100.77';
        $logger = new AuditLogger($this->database, str_repeat("\xAB", 32));
        $logger->log(new UserContext(7, ['forum:write'], 'client-x'), 'create_post', 'success', ['post_id' => 12]);

        $row = $this->database->fetchOne($this->database->select('mcp_audit', '*', '', ['limit' => 1]));
        self::assertNotNull($row);
        self::assertNotSame(hash('sha256', '198.51.100.77'), (string) $row['ip_hash']);
        self::assertSame(64, strlen((string) $row['ip_hash']));
    }

    public function testSessionStoreIsolatesOwnersAndGarbageCollects(): void
    {
        $ownerA = new MybbSessionStore($this->database, str_repeat('a', 64), 3600);
        $ownerB = new MybbSessionStore($this->database, str_repeat('b', 64), 3600);
        $uuid = Uuid::v4();

        self::assertTrue($ownerA->write($uuid, '{"hello":"world"}'));
        self::assertTrue($ownerA->exists($uuid));
        self::assertSame('{"hello":"world"}', $ownerA->read($uuid));
        self::assertFalse($ownerB->exists($uuid));
        self::assertFalse($ownerB->read($uuid));

        $this->driver->write_query('UPDATE '.TABLE_PREFIX.'mcp_sessions SET updated_at='.(TIME_NOW - 7200));
        $removed = $ownerA->gc();
        self::assertCount(1, $removed);
        self::assertFalse($ownerA->exists($uuid));
    }

    public function testIdentityLoaderRejectsBannedUserEvenWhenAllGroupsAllowedAndHandlesFalseDisplayGroup(): void
    {
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'users (uid integer PRIMARY KEY, username text, usergroup integer, additionalgroups text, displaygroup integer, totalpms integer, unreadpms integer, language text)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'userfields (ufid integer PRIMARY KEY)');
        $this->driver->insert_query('users', [
            'uid' => 5,
            'username' => 'banned_user',
            'usergroup' => 7,
            'additionalgroups' => '',
            'displaygroup' => 999,
            'totalpms' => 0,
            'unreadpms' => 0,
            'language' => 'english',
        ]);

        MybbTestState::$usergroups = [
            1 => ['canview' => 1, 'isbannedgroup' => 0],
            7 => ['canview' => 1, 'isbannedgroup' => 1],
        ];
        MybbTestState::$displayGroup = false;

        $GLOBALS['cache'] = new class {
            /** @return array<int, array<string, mixed>> */
            public function read(string $name): array
            {
                return MybbTestState::$usergroups;
            }
        };
        $GLOBALS['lang'] = new class {
            public function language_exists(string $language): bool { return true; }
            public function set_language(string $language): void {}
            public function load(string $section): void {}
        };
        $GLOBALS['mybb'] = (object) [
            'settings' => [
                'boardclosed' => 0,
                'bblanguage' => 'english',
                'mybb_mcp_allowed_groups' => '-1',
            ],
            'user' => [],
            'usergroup' => [],
        ];

        $this->expectException(AccessDenied::class);
        $this->expectExceptionMessage('Banned accounts');
        (new IdentityLoader())->load(5);
    }

    public function testCleanupTaskPrunesExpiredFamiliesAuditAndRevokedDcrWhileKeepingCimdTombstone(): void
    {
        require_once dirname(__DIR__, 2).'/Upload/inc/tasks/mybb_mcp_cleanup.php';

        $GLOBALS['mybb'] = (object) ['settings' => ['mybb_mcp_audit_retention_days' => '30']];
        $old = TIME_NOW - (100 * 86400);
        $recent = TIME_NOW - 10;

        $this->database->insert('oauth_families', [
            'family_id' => str_repeat('1', 64),
            'grant_id' => str_repeat('g', 64),
            'client_id' => 'old-dcr',
            'client_revision' => '',
            'uid' => 1,
            'resource_uri' => 'https://forum.example/mcp.php',
            'created_at' => $old,
            'expires_at' => $old,
            'revoked_at' => $old,
            'revoke_reason' => 'revoked',
        ]);
        $this->database->insert('oauth_clients', [
            'client_id' => 'old-dcr',
            'client_name' => 'Old DCR',
            'redirect_uris' => '["https://client.example/cb"]',
            'requested_scopes' => 'forum:read',
            'created_at' => $old,
            'last_used_at' => $old,
            'revoked_at' => $old,
        ]);
        $cimdKey = 'cimd_'.str_repeat('a', 64);
        $this->database->insert('oauth_clients', [
            'client_id' => $cimdKey,
            'client_name' => 'Revoked CIMD',
            'redirect_uris' => '["https://cimd.example/cb"]',
            'requested_scopes' => 'forum:read',
            'created_at' => $old,
            'last_used_at' => $old,
            'revoked_at' => $old,
        ]);
        $this->database->insert('oauth_cimd_clients', [
            'client_key' => $cimdKey,
            'client_id_url' => 'https://cimd.example/client.json',
            'metadata_json' => '{}',
            'metadata_hash' => str_repeat('b', 64),
            'pending_metadata_hash' => '',
            'etag' => '',
            'last_modified' => '',
            'fetched_at' => $old,
            'expires_at' => $old,
            'last_used_at' => $old,
            'created_at' => $old,
        ]);
        $this->database->insert('audit', [
            'uid' => 1,
            'client_id' => 'c1',
            'tool_name' => 'create_post',
            'status_value' => 'success',
            'metadata_json' => '{}',
            'ip_hash' => str_repeat('0', 64),
            'created_at' => $old,
        ]);
        $this->database->insert('audit', [
            'uid' => 1,
            'client_id' => 'c1',
            'tool_name' => 'create_post',
            'status_value' => 'success',
            'metadata_json' => '{}',
            'ip_hash' => str_repeat('0', 64),
            'created_at' => $recent,
        ]);

        task_mybb_mcp_cleanup(['tid' => 1]);

        self::assertSame([], $this->database->fetchAll($this->database->select('mcp_oauth_families')));
        self::assertNull($this->database->fetchOne($this->database->select('mcp_oauth_clients', '*', "client_id='old-dcr'")));
        // Revoked CIMD tombstone must remain intact.
        self::assertNotNull($this->database->fetchOne($this->database->select('mcp_oauth_clients', '*', "client_id='".$cimdKey."'")));
        self::assertCount(1, $this->database->fetchAll($this->database->select('mcp_audit')));
        self::assertNotEmpty(MybbTestState::$taskLogs);
    }
}
