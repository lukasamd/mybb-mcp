<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

final class RedirectUriValidator
{
    public function isAllowed(string $uri): bool
    {
        if (strlen($uri) > 512 || filter_var($uri, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $parts = parse_url($uri);
        if (!is_array($parts) || isset($parts['fragment']) || isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        $host = strtolower(trim((string) ($parts['host'] ?? ''), '[]'));
        if ($scheme === 'https' && $host !== '') {
            return true;
        }

        if ($scheme !== 'http') {
            return false;
        }

        if ($host === 'localhost' || $host === '::1') {
            return true;
        }

        $packed = @inet_pton($host);
        if ($packed === false || strlen($packed) !== 4) {
            return false;
        }

        return ord($packed[0]) === 127;
    }
}
