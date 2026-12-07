<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

final class ResolvedClient
{
    /**
     * @param list<string> $redirectUris
     * @param list<string> $requestedScopes
     */
    public function __construct(
        public readonly string $key,
        public readonly string $protocolId,
        public readonly string $name,
        public readonly array $redirectUris,
        public readonly array $requestedScopes,
        public readonly bool $cimd,
        public readonly string $revision = '',
    ) {
    }

    public function allowsRedirect(string $redirectUri): bool
    {
        if (in_array($redirectUri, $this->redirectUris, true)) {
            return true;
        }

        // RFC 8252 Section 7.3: native loopback redirects registered without an
        // explicit port may match an ephemeral port on the same loopback host/path/query.
        foreach ($this->redirectUris as $registered) {
            if (self::matchesLoopbackEphemeralPort($registered, $redirectUri)) {
                return true;
            }
        }

        return false;
    }

    private static function matchesLoopbackEphemeralPort(string $registered, string $candidate): bool
    {
        $regParts = parse_url($registered);
        $candParts = parse_url($candidate);
        if (!is_array($regParts) || !is_array($candParts)) {
            return false;
        }
        if (strtolower((string) ($regParts['scheme'] ?? '')) !== 'http'
            || strtolower((string) ($candParts['scheme'] ?? '')) !== 'http') {
            return false;
        }
        if (isset($regParts['port']) || !isset($candParts['port'])) {
            return false;
        }
        $port = (int) $candParts['port'];
        if ($port < 1 || $port > 65535) {
            return false;
        }
        $regHost = strtolower(trim((string) ($regParts['host'] ?? ''), '[]'));
        $candHost = strtolower(trim((string) ($candParts['host'] ?? ''), '[]'));
        if ($regHost === '' || $regHost !== $candHost || !self::isLoopbackIp($regHost)) {
            return false;
        }
        if (isset($regParts['user']) || isset($regParts['pass']) || isset($regParts['fragment'])
            || isset($candParts['user']) || isset($candParts['pass']) || isset($candParts['fragment'])) {
            return false;
        }

        return ((string) ($regParts['path'] ?? '')) === ((string) ($candParts['path'] ?? ''))
            && ((string) ($regParts['query'] ?? '')) === ((string) ($candParts['query'] ?? ''));
    }

    private static function isLoopbackIp(string $host): bool
    {
        if ($host === '::1') {
            return true;
        }
        $packed = @inet_pton($host);

        return $packed !== false && strlen($packed) === 4 && ord($packed[0]) === 127;
    }
}
