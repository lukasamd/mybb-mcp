<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\CimdTransportException;
use MybbMcp\Auth\Cimd\ClientIdentifierUrl;
use MybbMcp\Auth\Cimd\CurlDocumentFetcher;
use MybbMcp\Auth\Cimd\DnsResolver;
use MybbMcp\Auth\Cimd\DocumentFetcher;
use MybbMcp\Auth\Cimd\DocumentFetchResult;
use MybbMcp\Auth\Cimd\JsonMediaType;
use MybbMcp\Auth\Cimd\NativeDnsResolver;
use MybbMcp\Auth\Cimd\PublicIpPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CimdTransportContractTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function jsonMediaTypes(): iterable
    {
        yield 'json' => ['application/json'];
        yield 'json with charset' => ['Application/JSON; charset=utf-8'];
        yield 'problem json' => ['application/problem+json'];
        yield 'vendor json' => ['application/vnd.example.client+json;version=1'];
    }

    #[DataProvider('jsonMediaTypes')]
    public function testAllowsJsonMediaTypes(string $contentType): void
    {
        self::assertTrue(JsonMediaType::isAllowed($contentType));
    }

    public function testRejectsNonJsonAndAmbiguousMediaTypes(): void
    {
        self::assertFalse(JsonMediaType::isAllowed('text/json'));
        self::assertFalse(JsonMediaType::isAllowed('application/jsonp'));
        self::assertFalse(JsonMediaType::isAllowed('application/*+json'));
        self::assertFalse(JsonMediaType::isAllowed(''));
    }

    public function testFetcherContractCanBeStubbedWithoutNetwork(): void
    {
        $fetcher = new class implements DocumentFetcher {
            public function fetch(ClientIdentifierUrl $url): DocumentFetchResult
            {
                return new DocumentFetchResult(
                    200,
                    '{"client_id":"' . $url->value() . '"}',
                    'application/json',
                    ['cache-control' => 'max-age=3600'],
                );
            }
        };

        $result = $fetcher->fetch(ClientIdentifierUrl::fromString('https://client.example/client.json'));

        self::assertSame(200, $result->status);
        self::assertSame('application/json', $result->contentType);
        self::assertSame('max-age=3600', $result->headers['cache-control']);
    }

    public function testNativeResolverDoesNotPerformDnsForIpLiteral(): void
    {
        self::assertSame(['8.8.8.8'], (new NativeDnsResolver())->resolve('8.8.8.8'));
        self::assertSame(['2606:4700:4700::1111'], (new NativeDnsResolver())->resolve('2606:4700:4700::1111'));
    }

    public function testCurlFetcherRejectsUnsafeDnsBeforeOpeningConnection(): void
    {
        if (!extension_loaded('curl')) {
            self::markTestSkipped('The minimal syntax-test image does not provide ext-curl.');
        }

        $dns = new class implements DnsResolver {
            /** @return list<string> */
            public function resolve(string $host): array
            {
                return ['127.0.0.1'];
            }
        };
        $fetcher = new CurlDocumentFetcher($dns, new PublicIpPolicy());

        try {
            $fetcher->fetch(ClientIdentifierUrl::fromString('https://client.example/client.json'));
            self::fail('The fetcher accepted a loopback DNS result.');
        } catch (CimdTransportException $exception) {
            self::assertSame('ssrf_blocked', $exception->reason);
        }
    }
}
