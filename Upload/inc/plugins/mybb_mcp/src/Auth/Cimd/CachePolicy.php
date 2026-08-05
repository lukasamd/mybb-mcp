<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class CachePolicy
{
    private const DEFAULT_TTL = 3600;
    private const MIN_TTL = 300;
    private const MAX_TTL = 86400;

    /** @param array<string, string> $headers */
    public function expiresAt(array $headers, int $now): int
    {
        $cacheControl = strtolower($headers['cache-control'] ?? '');
        if (preg_match('/(?:^|,)\s*(?:no-store|no-cache)(?:\s*(?:,|$)|=)/', $cacheControl) === 1) {
            return $now;
        }

        $ttl = self::DEFAULT_TTL;
        if (preg_match('/(?:^|,)\s*s-maxage\s*=\s*"?(\d+)"?/', $cacheControl, $matches) === 1) {
            $ttl = (int) $matches[1];
        } elseif (preg_match('/(?:^|,)\s*max-age\s*=\s*"?(\d+)"?/', $cacheControl, $matches) === 1) {
            $ttl = (int) $matches[1];
        } elseif (isset($headers['expires'])) {
            $expires = strtotime($headers['expires']);
            if ($expires !== false) {
                $ttl = max(0, $expires - $now);
            }
        }
        $age = isset($headers['age']) && ctype_digit($headers['age']) ? (int) $headers['age'] : 0;
        $ttl = max(self::MIN_TTL, min(self::MAX_TTL, $ttl - $age));

        return $now + $ttl;
    }
}
