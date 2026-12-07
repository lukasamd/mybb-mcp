<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\ClientIdentifierUrl;
use MybbMcp\Auth\Cimd\ConditionalDocumentFetcher;
use MybbMcp\Auth\Cimd\DocumentFetchResult;
use MybbMcp\Auth\Cimd\PublicIpPolicy;
use MybbMcp\Auth\CimdClientResolver;
use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweTokenCodec;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthMetadata;
use MybbMcp\Auth\OAuthService;
use MybbMcp\Auth\Pkce;
use MybbMcp\Auth\ResolvedClient;
use MybbMcp\Config\Scopes;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Database\SchemaInstaller;
use MybbMcp\Mcp\AccessTokenValidator;
use MybbMcp\Mcp\Endpoint;
use MybbMcp\Runtime\RateLimiter;
use MybbMcp\Support\Base64Url;
use MybbMcp\Tests\Support\MybbTestState;
use MybbMcp\Tests\Support\SqliteMybbDriver;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__).'/Support/MybbRuntimeStubs.php';

final class EndpointAndAuthExtensionsTest extends TestCase
{
    private SqliteMybbDriver $driver;
    private MybbDatabase $database;
    private OAuthService $oauth;
    private JweTokenCodec $codec;

    protected function setUp(): void
    {
        MybbTestState::reset();
        $this->driver = new SqliteMybbDriver();
        $this->database = new MybbDatabase($this->driver);
        $GLOBALS['db'] = $this->driver;
        (new SchemaInstaller($this->database))->install();
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'users (uid integer PRIMARY KEY, username text, usergroup integer, additionalgroups text)');
        $this->driver->insert_query('users', ['uid' => 42, 'username' => 'alice', 'usergroup' => 2, 'additionalgroups' => '']);
        $this->driver->insert_query('users', ['uid' => 77, 'username' => 'banned', 'usergroup' => 7, 'additionalgroups' => '']);

        $GLOBALS['mybb'] = (object) ['settings' => [
            'bburl' => 'https://forum.example',
            'mybb_mcp_allowed_groups' => '-1',
            'mybb_mcp_cimd_enabled' => '1',
            'mybb_mcp_cimd_fetch_limit' => '10',
        ]];
        $GLOBALS['cache'] = new class {
            /** @return array<int, array<string, mixed>> */
            public function read(string $name): array
            {
                return [
                    2 => ['canview' => 1, 'isbannedgroup' => 0],
                    7 => ['canview' => 1, 'isbannedgroup' => 1],
                ];
            }
        };

        $kid = str_repeat('a', 22);
        $ring = new JweKeyRing($kid, [
            $kid => ['created_at' => TIME_NOW, 'access' => str_repeat("\x11", 32), 'refresh' => str_repeat("\x22", 32)],
        ]);
        $this->codec = new JweTokenCodec($ring);
        $this->oauth = new OAuthService($this->database, new ClientRegistry($this->database), $this->codec);
    }

    public function testEndpointAllowedHostsAndWwwAuthenticateCompliance(): void
    {
        self::assertSame(['forum.example'], Endpoint::allowedHosts('https://forum.example'));
        self::assertSame(['forum.example', 'proxy.example'], Endpoint::allowedHosts('https://forum.example', ['proxy.example']));
        self::assertContains('localhost', Endpoint::allowedHosts('http://localhost:8080'));
        self::assertContains('127.0.0.1', Endpoint::allowedHosts('http://localhost:8080'));

        $noTokenHeader = Endpoint::wwwAuthenticateHeader('https://forum.example/mcp-oauth.php', false);
        self::assertStringNotContainsString('error="invalid_token"', $noTokenHeader);
        $badTokenHeader = Endpoint::wwwAuthenticateHeader('https://forum.example/mcp-oauth.php', true);
        self::assertStringContainsString('error="invalid_token"', $badTokenHeader);
    }

    public function testAccessTokenValidatorReusesPrevalidatedTokenWithoutRedundantValidation(): void
    {
        $validator = new AccessTokenValidator($this->oauth, [
            'uid' => 42,
            'client_id' => 'client-1',
            'scopes' => 'forum:read profile:read',
        ], 'raw-token-abc');

        $result = $validator->validate('raw-token-abc');
        self::assertTrue($result->isAllowed());
        self::assertSame(42, $result->getAttributes()['oauth.user_id']);
        self::assertSame(['forum:read', 'profile:read'], $result->getAttributes()['oauth.scopes']);
    }

    public function testLoopbackEphemeralPortMatchingForNativeClients(): void
    {
        $client = new ResolvedClient(
            'client-1',
            'https://native.example/client.json',
            'Native App',
            ['http://127.0.0.1/callback', 'http://[::1]/cb', 'https://app.example/cb', 'http://127.0.0.1:8080/fixed'],
            ['forum:read'],
            true,
        );

        self::assertTrue($client->allowsRedirect('http://127.0.0.1:54321/callback'));
        self::assertTrue($client->allowsRedirect('http://[::1]:60000/cb'));
        self::assertFalse($client->allowsRedirect('http://127.0.0.1:54321/other'));
        self::assertFalse($client->allowsRedirect('http://127.0.0.1:9999/fixed'));
        self::assertFalse($client->allowsRedirect('https://app.example:8443/cb'));
    }

    public function testOAuthDefaultsOmittedScopeOmitsEmptyStateAllowsOmittedRefreshResourceAndRevokesOnCodeReuse(): void
    {
        $registry = new ClientRegistry($this->database);
        $registered = $registry->register([
            'client_name' => 'Test Client',
            'redirect_uris' => ['https://client.example/cb'],
            'grant_types' => ['authorization_code', 'refresh_token'],
            'scope' => 'forum:read offline_access',
        ]);
        $verifier = str_repeat('v', 43);
        $challenge = Base64Url::encode(hash('sha256', $verifier, true));

        // Omit scope and state completely.
        $reqToken = $this->oauth->createPendingRequest([
            'response_type' => 'code',
            'client_id' => $registered['client_id'],
            'redirect_uri' => 'https://client.example/cb',
            'resource' => OAuthMetadata::resource(),
            'code_challenge' => $challenge,
            'code_challenge_method' => 'S256',
        ], '203.0.113.10');

        // Banned user cannot authorize even with all groups (-1).
        self::assertFalse($this->oauth->userCanAuthorize(77));
        self::assertTrue($this->oauth->userCanAuthorize(42));

        $redirectUrl = $this->oauth->completeAuthorization($reqToken, 42, true);
        self::assertStringNotContainsString('state=', $redirectUrl);
        parse_str((string) parse_url($redirectUrl, PHP_URL_QUERY), $query);
        self::assertIsString($query['code'] ?? null);

        $tokens = $this->oauth->exchange([
            'grant_type' => 'authorization_code',
            'client_id' => $registered['client_id'],
            'code' => $query['code'],
            'redirect_uri' => 'https://client.example/cb',
            'resource' => OAuthMetadata::resource(),
            'code_verifier' => $verifier,
        ]);
        self::assertIsString($tokens['access_token'] ?? null);
        self::assertIsString($tokens['refresh_token'] ?? null);

        // Refresh without explicit resource succeeds.
        $refreshed = $this->oauth->exchange([
            'grant_type' => 'refresh_token',
            'client_id' => $registered['client_id'],
            'refresh_token' => $tokens['refresh_token'],
        ]);
        self::assertIsString($refreshed['access_token'] ?? null);

        // Replaying the authorization code revokes the active token family.
        try {
            $this->oauth->exchange([
                'grant_type' => 'authorization_code',
                'client_id' => $registered['client_id'],
                'code' => $query['code'],
                'redirect_uri' => 'https://client.example/cb',
                'resource' => OAuthMetadata::resource(),
                'code_verifier' => $verifier,
            ]);
            self::fail('Replayed code should fail.');
        } catch (OAuthException) {
        }

        // Previously refreshed access token is now revoked!
        $this->expectException(OAuthException::class);
        $this->oauth->validateAccessToken($refreshed['access_token']);
    }

    public function testAdminCanRevokeIndividualGrant(): void
    {
        $registry = new ClientRegistry($this->database);
        $registered = $registry->register([
            'client_name' => 'Test Client',
            'redirect_uris' => ['https://client.example/cb'],
            'scope' => 'forum:read',
        ]);
        $verifier = str_repeat('a', 43);
        $req = $this->oauth->createPendingRequest([
            'response_type' => 'code',
            'client_id' => $registered['client_id'],
            'redirect_uri' => 'https://client.example/cb',
            'resource' => OAuthMetadata::resource(),
            'code_challenge' => Base64Url::encode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
            'scope' => 'forum:read',
        ], '203.0.113.10');
        $this->oauth->completeAuthorization($req, 42, true);

        $grants = $this->oauth->grantsForUser(42);
        self::assertCount(1, $grants);
        self::assertTrue($this->oauth->revokeGrantByAdmin((string) $grants[0]['grant_id'], 1));
        self::assertFalse($this->oauth->revokeGrantByAdmin((string) $grants[0]['grant_id'], 1));
    }

    public function testCimdConditional304RevalidationAndCachePurge(): void
    {
        $url = 'https://client.example/oauth/metadata.json';
        $fetcher = new class($url) implements ConditionalDocumentFetcher {
            public int $calls = 0;
            public ?string $seenEtag = null;

            public function __construct(private readonly string $url) {}

            public function fetch(ClientIdentifierUrl $url): DocumentFetchResult
            {
                return $this->fetchConditional($url);
            }

            public function fetchConditional(ClientIdentifierUrl $url, ?string $etag = null, ?string $lastModified = null): DocumentFetchResult
            {
                ++$this->calls;
                $this->seenEtag = $etag;
                if ($etag === '"v1"') {
                    return new DocumentFetchResult(304, '', '', ['cache-control' => 'max-age=600', 'etag' => '"v1"']);
                }

                return new DocumentFetchResult(200, json_encode([
                    'client_id' => $this->url,
                    'client_name' => 'Conditional CIMD',
                    'redirect_uris' => ['https://client.example/cb'],
                    'token_endpoint_auth_method' => 'none',
                ], JSON_THROW_ON_ERROR), 'application/json', ['cache-control' => 'max-age=300', 'etag' => '"v1"']);
            }
        };

        $resolver = new CimdClientResolver($this->database, $fetcher, new RateLimiter($this->database));
        $first = $resolver->resolveForAuthorization($url, '203.0.113.10');
        self::assertNotNull($first);
        self::assertSame(1, $fetcher->calls);

        // Expire cache without clearing etag -> triggers conditional 304.
        $this->database->update('oauth_cimd_clients', ['expires_at' => TIME_NOW - 10], "client_key='".$first->key."'");
        $second = $resolver->resolveForAuthorization($url, '203.0.113.10');
        self::assertNotNull($second);
        self::assertSame(2, $fetcher->calls);
        self::assertSame('"v1"', $fetcher->seenEtag);

        // Purge cache clears etag & expires_at -> forces full 200 refetch.
        self::assertTrue($resolver->purgeCache($first->key));
        $third = $resolver->resolveForAuthorization($url, '203.0.113.10');
        self::assertNotNull($third);
        self::assertSame(3, $fetcher->calls);
        self::assertNull($fetcher->seenEtag);
    }

    public function testPublicIpPolicyAndModerationScopeGatingAndPkceNewlineRejection(): void
    {
        $policy = new PublicIpPolicy();
        self::assertFalse($policy->isPublic('::127.0.0.1'));
        self::assertFalse($policy->isPublic('::ffff:0:127.0.0.1'));
        self::assertTrue($policy->isPublic('2606:4700:4700::1111'));

        self::assertFalse(Pkce::verify(str_repeat('a', 43)."\n", Base64Url::encode(hash('sha256', str_repeat('a', 43)."\n", true))));

        // Moderation scopes are disabled by default.
        self::assertFalse(Scopes::isValid('mod:read'));
        self::assertFalse(Scopes::isValid('mod:write'));

        $GLOBALS['mybb']->settings['mybb_mcp_tool_list_unapproved_threads'] = '1';
        $GLOBALS['mybb']->settings['mybb_mcp_tool_moderate_thread'] = '1';
        self::assertTrue(Scopes::isValid('mod:read mod:write'));
    }
}
