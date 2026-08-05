<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\CimdClientResolver;
use MybbMcp\Auth\ClientMetadataValidator;
use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Database\MybbDatabase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CimdIdentityAndMetadataValidationTest extends TestCase
{
    public function testInternalKeyUsesTheExactProtocolIdentifierBytes(): void
    {
        $identifier = 'https://Client.Example:443/oauth/client.json?first=1&second=2';

        self::assertSame('cimd_'.hash('sha256', $identifier), CimdClientResolver::keyFor($identifier));
        self::assertNotSame(
            CimdClientResolver::keyFor($identifier),
            CimdClientResolver::keyFor('https://client.example/oauth/client.json?second=2&first=1'),
        );
        self::assertNotSame(
            CimdClientResolver::keyFor($identifier),
            CimdClientResolver::keyFor($identifier.'/'),
        );
    }

    public function testInternalCimdKeyCannotBePresentedAsAProtocolClientIdentifier(): void
    {
        $key = CimdClientResolver::keyFor('https://client.example/oauth/client.json');
        $registry = new ClientRegistry(new MybbDatabase(new \stdClass()));

        self::assertTrue(CimdClientResolver::isInternalKey($key));
        self::assertNull($registry->resolveForAuthorization($key, 'test-address'));
        self::assertNull($registry->resolveProtocolId($key));
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function rejectedClientMetadata(): iterable
    {
        $valid = [
            'client_name' => 'Test client',
            'redirect_uris' => ['https://client.example/callback'],
            'token_endpoint_auth_method' => 'none',
            'grant_types' => ['authorization_code', 'refresh_token'],
            'response_types' => ['code'],
            'scope' => 'forum:read offline_access',
        ];

        yield 'client secret' => [array_replace($valid, ['client_secret' => 'secret']), 'invalid_client_metadata'];
        yield 'client secret expiry' => [array_replace($valid, ['client_secret_expires_at' => 0]), 'invalid_client_metadata'];
        yield 'symmetric client authentication' => [array_replace($valid, ['token_endpoint_auth_method' => 'client_secret_basic']), 'invalid_client_metadata'];
        yield 'private key authentication' => [array_replace($valid, ['token_endpoint_auth_method' => 'private_key_jwt']), 'invalid_client_metadata'];
        yield 'malformed redirects' => [array_replace($valid, ['redirect_uris' => 'https://client.example/callback']), 'invalid_redirect_uri'];
        yield 'redirect containing credentials' => [array_replace($valid, ['redirect_uris' => ['https://user:secret@client.example/callback']]), 'invalid_redirect_uri'];
        yield 'malformed grant types' => [array_replace($valid, ['grant_types' => 'authorization_code']), 'invalid_client_metadata'];
        yield 'unsupported response type' => [array_replace($valid, ['response_types' => ['token']]), 'invalid_client_metadata'];
        yield 'unsupported scope' => [array_replace($valid, ['scope' => 'forum:read unknown:scope']), 'invalid_client_metadata'];
    }

    /** @param array<string, mixed> $metadata */
    #[DataProvider('rejectedClientMetadata')]
    public function testSharedMetadataValidatorRejectsSecretsPrivateAuthenticationAndMalformedValues(
        array $metadata,
        string $expectedError,
    ): void {
        try {
            (new ClientMetadataValidator())->validate($metadata);
            self::fail('Invalid OAuth client metadata was accepted.');
        } catch (OAuthException $exception) {
            self::assertSame($expectedError, $exception->error);
            self::assertSame(400, $exception->status);
        }
    }

    public function testSharedMetadataValidatorProducesPredictableNormalizedValues(): void
    {
        $validated = (new ClientMetadataValidator())->validate([
            'client_name' => '  Test client  ',
            'redirect_uris' => [
                'https://client.example/callback',
                'https://client.example/callback',
                'http://127.0.0.1:8080/callback',
            ],
            'token_endpoint_auth_method' => 'none',
            'grant_types' => ['authorization_code', 'refresh_token', 'refresh_token'],
            'response_types' => ['code'],
            'scope' => 'forum:read offline_access forum:read',
        ]);

        self::assertSame('Test client', $validated->name);
        self::assertSame(
            ['https://client.example/callback', 'http://127.0.0.1:8080/callback'],
            $validated->redirectUris,
        );
        self::assertSame(['authorization_code', 'refresh_token'], $validated->grantTypes);
        self::assertSame(['forum:read', 'offline_access'], $validated->scopes);
    }

    public function testAuthorizationCodeOnlyClientCannotReceiveOfflineAccess(): void
    {
        $metadata = [
            'client_name' => 'Browser client',
            'redirect_uris' => ['https://client.example/callback'],
            'grant_types' => ['authorization_code'],
        ];
        $validated = (new ClientMetadataValidator())->validate($metadata);
        self::assertNotContains('offline_access', $validated->scopes);

        $this->expectException(OAuthException::class);
        (new ClientMetadataValidator())->validate(array_replace($metadata, ['scope' => 'forum:read offline_access']));
    }
}
