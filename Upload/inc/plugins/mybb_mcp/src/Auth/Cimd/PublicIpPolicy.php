<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class PublicIpPolicy
{
    /** @var list<array{string, int}> */
    private const BLOCKED_IPV4 = [
        ['0.0.0.0', 8],
        ['10.0.0.0', 8],
        ['100.64.0.0', 10],
        ['127.0.0.0', 8],
        ['169.254.0.0', 16],
        ['172.16.0.0', 12],
        ['192.0.0.0', 24],
        ['192.0.2.0', 24],
        ['192.31.196.0', 24],
        ['192.52.193.0', 24],
        ['192.88.99.0', 24],
        ['192.168.0.0', 16],
        ['192.175.48.0', 24],
        ['198.18.0.0', 15],
        ['198.51.100.0', 24],
        ['203.0.113.0', 24],
        ['224.0.0.0', 4],
        ['240.0.0.0', 4],
    ];

    /** @var list<array{string, int}> */
    private const BLOCKED_IPV6 = [
        ['::', 96],
        ['::ffff:0:0', 96],
        ['::ffff:0:0:0', 96],
        ['64:ff9b::', 96],
        ['64:ff9b:1::', 48],
        ['100::', 64],
        ['2001::', 23],
        ['2001:db8::', 32],
        ['2002::', 16],
        ['3fff::', 20],
        ['5f00::', 16],
        ['fc00::', 7],
        ['fec0::', 10],
        ['fe80::', 10],
        ['ff00::', 8],
        ['2620:4f:8000::', 48],
    ];

    public function isPublic(string $address): bool
    {
        $packed = @inet_pton($address);
        if ($packed === false) {
            return false;
        }

        $blocked = strlen($packed) === 4 ? self::BLOCKED_IPV4 : self::BLOCKED_IPV6;
        foreach ($blocked as [$network, $prefixLength]) {
            $packedNetwork = inet_pton($network);
            if ($packedNetwork !== false && self::matchesPrefix($packed, $packedNetwork, $prefixLength)) {
                return false;
            }
        }

        return true;
    }

    /** @param list<string> $addresses */
    public function assertAllPublic(array $addresses): void
    {
        if ($addresses === []) {
            throw new CimdTransportException('dns_failed', 'The CIMD host has no usable address records.');
        }

        foreach ($addresses as $address) {
            if (!$this->isPublic($address)) {
                throw new CimdTransportException('ssrf_blocked', 'The CIMD host resolves to a non-public address.');
            }
        }
    }

    private static function matchesPrefix(string $address, string $network, int $prefixLength): bool
    {
        if (strlen($address) !== strlen($network)) {
            return false;
        }

        $fullBytes = intdiv($prefixLength, 8);
        if ($fullBytes > 0 && substr($address, 0, $fullBytes) !== substr($network, 0, $fullBytes)) {
            return false;
        }

        $remainingBits = $prefixLength % 8;
        if ($remainingBits === 0) {
            return true;
        }

        $mask = (0xff << (8 - $remainingBits)) & 0xff;

        return (ord($address[$fullBytes]) & $mask) === (ord($network[$fullBytes]) & $mask);
    }
}
