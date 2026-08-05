<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class NativeDnsResolver implements DnsResolver
{
    public function resolve(string $host): array
    {
        if (@inet_pton($host) !== false) {
            return [$host];
        }

        if (!function_exists('dns_get_record')) {
            throw new CimdTransportException('dns_unavailable', 'DNS resolution is unavailable.');
        }

        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        if (!is_array($records)) {
            throw new CimdTransportException('dns_failed', 'The CIMD host could not be resolved.');
        }

        $addresses = [];
        foreach ($records as $record) {
            $address = null;
            if (($record['type'] ?? null) === 'A' && isset($record['ip']) && is_string($record['ip'])) {
                $address = $record['ip'];
            } elseif (($record['type'] ?? null) === 'AAAA' && isset($record['ipv6']) && is_string($record['ipv6'])) {
                $address = $record['ipv6'];
            }

            if ($address !== null && @inet_pton($address) !== false && !in_array($address, $addresses, true)) {
                $addresses[] = $address;
            }
        }

        if ($addresses === []) {
            throw new CimdTransportException('dns_failed', 'The CIMD host has no usable address records.');
        }

        return $addresses;
    }
}
