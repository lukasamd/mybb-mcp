<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class ClientIdentifierUrl
{
    private const MAX_LENGTH = 2048;

    private function __construct(
        private readonly string $value,
        private readonly string $host,
        private readonly int $port,
    ) {
    }

    public static function fromString(string $value): self
    {
        if ($value === '' || strlen($value) > self::MAX_LENGTH || preg_match('/[\x00-\x20\x7f]/', $value) === 1) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier URL is invalid.');
        }

        if (filter_var($value, FILTER_VALIDATE_URL) === false) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier URL is invalid.');
        }

        $parts = parse_url($value);
        if (!is_array($parts)
            || strtolower((string) ($parts['scheme'] ?? '')) !== 'https'
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])
        ) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier must be an HTTPS URL without credentials or a fragment.');
        }

        $rawHost = (string) ($parts['host'] ?? '');
        $host = strtolower(trim($rawHost, '[]'));
        if (!self::isValidHost($host)) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier URL has an invalid host.');
        }

        $path = (string) ($parts['path'] ?? '');
        if ($path === '' || $path[0] !== '/' || self::containsDotSegment($path)) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier URL must have a safe, non-empty path.');
        }

        $port = isset($parts['port']) ? (int) $parts['port'] : 443;
        if ($port < 1 || $port > 65535) {
            throw new CimdTransportException('invalid_client_id_url', 'The CIMD client identifier URL has an invalid port.');
        }

        return new self($value, $host, $port);
    }

    public function value(): string
    {
        return $this->value;
    }

    public function host(): string
    {
        return $this->host;
    }

    public function port(): int
    {
        return $this->port;
    }

    private static function isValidHost(string $host): bool
    {
        if ($host === '' || strlen($host) > 253) {
            return false;
        }

        if (@inet_pton($host) !== false) {
            return true;
        }

        if ($host[strlen($host) - 1] === '.' || preg_match('/^[a-z0-9.-]+$/D', $host) !== 1) {
            return false;
        }

        foreach (explode('.', $host) as $label) {
            if ($label === ''
                || strlen($label) > 63
                || $label[0] === '-'
                || $label[strlen($label) - 1] === '-'
            ) {
                return false;
            }
        }

        return true;
    }

    private static function containsDotSegment(string $path): bool
    {
        $decoded = rawurldecode($path);
        foreach (explode('/', $decoded) as $segment) {
            if ($segment === '.' || $segment === '..') {
                return true;
            }
        }

        return false;
    }
}
