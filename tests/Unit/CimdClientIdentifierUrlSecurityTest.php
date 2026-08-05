<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\CimdTransportException;
use MybbMcp\Auth\Cimd\ClientIdentifierUrl;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CimdClientIdentifierUrlSecurityTest extends TestCase
{
    public function testPreservesExactIdentifierAndExposesConnectionAuthority(): void
    {
        $url = ClientIdentifierUrl::fromString('https://Client.Example:8443/oauth/client.json?version=2');

        self::assertSame('https://Client.Example:8443/oauth/client.json?version=2', $url->value());
        self::assertSame('client.example', $url->host());
        self::assertSame(8443, $url->port());
    }

    /** @return iterable<string, array{string}> */
    public static function invalidUrls(): iterable
    {
        yield 'http' => ['http://client.example/client.json'];
        yield 'credentials' => ['https://user:password@client.example/client.json'];
        yield 'fragment' => ['https://client.example/client.json#metadata'];
        yield 'no path' => ['https://client.example'];
        yield 'plain dot segment' => ['https://client.example/a/../client.json'];
        yield 'encoded dot segment' => ['https://client.example/a/%2e%2e/client.json'];
        yield 'encoded separator to dot segment' => ['https://client.example/a%2f..%2fclient.json'];
        yield 'empty host label' => ['https://client..example/client.json'];
        yield 'trailing root label' => ['https://client.example./client.json'];
        yield 'control character' => ["https://client.example/client.json\n"];
    }

    #[DataProvider('invalidUrls')]
    public function testRejectsUnsafeClientIdentifierUrls(string $value): void
    {
        $this->expectException(CimdTransportException::class);
        ClientIdentifierUrl::fromString($value);
    }
}
