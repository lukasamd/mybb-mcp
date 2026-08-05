<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\CimdTransportException;
use MybbMcp\Auth\Cimd\PublicIpPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CimdPublicIpPolicySecurityTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function publicAddresses(): iterable
    {
        yield 'public IPv4' => ['8.8.8.8'];
        yield 'second public IPv4' => ['1.1.1.1'];
        yield 'public IPv6' => ['2606:4700:4700::1111'];
        yield 'second public IPv6' => ['2001:4860:4860::8888'];
    }

    /** @return iterable<string, array{string}> */
    public static function blockedAddresses(): iterable
    {
        yield 'invalid' => ['not-an-ip'];
        yield 'unspecified IPv4' => ['0.0.0.0'];
        yield 'private IPv4' => ['10.0.0.1'];
        yield 'shared IPv4' => ['100.64.0.1'];
        yield 'loopback IPv4' => ['127.0.0.1'];
        yield 'link local IPv4' => ['169.254.1.1'];
        yield 'private 172 IPv4' => ['172.31.255.255'];
        yield 'private 192 IPv4' => ['192.168.1.1'];
        yield 'documentation IPv4' => ['198.51.100.2'];
        yield 'benchmark IPv4' => ['198.19.0.1'];
        yield 'multicast IPv4' => ['224.0.0.1'];
        yield 'reserved IPv4' => ['255.255.255.255'];
        yield 'unspecified IPv6' => ['::'];
        yield 'loopback IPv6' => ['::1'];
        yield 'mapped IPv4' => ['::ffff:8.8.8.8'];
        yield 'nat64 IPv6' => ['64:ff9b::808:808'];
        yield 'discard IPv6' => ['100::1'];
        yield 'documentation IPv6' => ['2001:db8::1'];
        yield 'segment routing IPv6' => ['5f00::1'];
        yield 'unique local IPv6' => ['fd00::1'];
        yield 'deprecated site local IPv6' => ['fec0::1'];
        yield 'link local IPv6' => ['fe80::1'];
        yield 'multicast IPv6' => ['ff02::1'];
    }

    #[DataProvider('publicAddresses')]
    public function testAcceptsOnlyOrdinaryPublicAddresses(string $address): void
    {
        self::assertTrue((new PublicIpPolicy())->isPublic($address));
    }

    #[DataProvider('blockedAddresses')]
    public function testBlocksSpecialUseAndInvalidAddresses(string $address): void
    {
        self::assertFalse((new PublicIpPolicy())->isPublic($address));
    }

    public function testRejectsEntireDnsAnswerWhenAnyAddressIsUnsafe(): void
    {
        $this->expectException(CimdTransportException::class);
        $this->expectExceptionMessage('non-public');

        (new PublicIpPolicy())->assertAllPublic(['203.0.114.10', '127.0.0.1']);
    }
}
