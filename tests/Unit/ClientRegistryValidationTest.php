<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Database\MybbDatabase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClientRegistryValidationTest extends TestCase
{
    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidMetadata(): iterable
    {
        $base = [
            'client_name' => 'Codex',
            'redirect_uris' => ['https://client.example/callback'],
        ];

        yield 'non-string name' => [array_replace($base, ['client_name' => ['Codex']])];
        yield 'non-array response types' => [array_replace($base, ['response_types' => 'code'])];
        yield 'non-array grant types' => [array_replace($base, ['grant_types' => 'authorization_code'])];
        yield 'missing authorization code grant' => [array_replace($base, ['grant_types' => ['refresh_token']])];
        yield 'non-string scope' => [array_replace($base, ['scope' => ['forum:read']])];
    }

    /** @param array<string, mixed> $metadata */
    #[DataProvider('invalidMetadata')]
    public function testMalformedMetadataProducesClientErrorInsteadOfTypeError(array $metadata): void
    {
        $registry = new ClientRegistry(new MybbDatabase(new \stdClass()));

        try {
            $registry->register($metadata);
            self::fail('Malformed metadata was accepted.');
        } catch (OAuthException $exception) {
            self::assertSame('invalid_client_metadata', $exception->error);
            self::assertSame(400, $exception->status);
        }
    }
}
