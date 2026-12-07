<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class CurlDocumentFetcher implements ConditionalDocumentFetcher
{
    private const MAX_BODY_BYTES = 5120;
    private const MAX_HEADER_BYTES = 16384;
    private const CACHE_HEADERS = ['cache-control', 'expires', 'age', 'etag', 'last-modified'];

    public function __construct(
        private readonly DnsResolver $dnsResolver = new NativeDnsResolver(),
        private readonly PublicIpPolicy $ipPolicy = new PublicIpPolicy(),
        private readonly int $connectTimeoutMs = 3000,
        private readonly int $timeoutMs = 7000,
    ) {
        if ($this->connectTimeoutMs < 1 || $this->timeoutMs < $this->connectTimeoutMs) {
            throw new \InvalidArgumentException('CIMD HTTP timeouts are invalid.');
        }
    }

    public function fetch(ClientIdentifierUrl $url): DocumentFetchResult
    {
        return $this->fetchConditional($url);
    }

    public function fetchConditional(
        ClientIdentifierUrl $url,
        ?string $etag = null,
        ?string $lastModified = null,
    ): DocumentFetchResult {
        if (!extension_loaded('curl') || !function_exists('curl_init')) {
            throw new CimdTransportException('curl_unavailable', 'The cURL extension is required to retrieve CIMD documents.');
        }
        $curlVersion = curl_version();
        if (!is_array($curlVersion) || (int) ($curlVersion['version_number'] ?? 0) < 0x073d00) {
            throw new CimdTransportException('curl_too_old', 'CIMD retrieval requires libcurl 7.61.0 or newer.');
        }

        $addresses = $this->dnsResolver->resolve($url->host());
        $this->ipPolicy->assertAllPublic($addresses);
        $targetUrl = $url->value();
        if ($targetUrl === '') {
            throw new \LogicException('A validated CIMD URL cannot be empty.');
        }

        $handle = curl_init();
        if ($handle === false) {
            throw new CimdTransportException('http_failed', 'The CIMD HTTP client could not be initialized.');
        }

        $body = '';
        $headers = [];
        $headerBytes = 0;
        $bodyTooLarge = false;
        $headersTooLarge = false;

        $writeBody = static function (\CurlHandle $unused, string $chunk) use (&$body, &$bodyTooLarge): int {
            if (strlen($body) + strlen($chunk) > self::MAX_BODY_BYTES) {
                $bodyTooLarge = true;

                return 0;
            }

            $body .= $chunk;

            return strlen($chunk);
        };

        $writeHeader = static function (\CurlHandle $unused, string $line) use (&$headers, &$headerBytes, &$headersTooLarge): int {
            $lineLength = strlen($line);
            $headerBytes += $lineLength;
            if ($headerBytes > self::MAX_HEADER_BYTES) {
                $headersTooLarge = true;

                return 0;
            }

            if (str_starts_with($line, 'HTTP/')) {
                $headers = [];
            } else {
                $separator = strpos($line, ':');
                if ($separator !== false) {
                    $name = strtolower(trim(substr($line, 0, $separator)));
                    $value = trim(substr($line, $separator + 1));
                    if ($name !== '' && preg_match('/^[a-z0-9!#$%&\'*+.^_`|~-]+$/D', $name) === 1) {
                        $headers[$name] = isset($headers[$name]) ? $headers[$name].', '.$value : $value;
                    }
                }
            }

            return $lineLength;
        };

        $requestHeaders = ['Accept: application/json, application/*+json'];
        if ($etag !== null && $etag !== '' && preg_match('/^[\x21-\x7E\t ]{1,255}$/D', $etag) === 1) {
            $requestHeaders[] = 'If-None-Match: '.$etag;
        }
        if ($lastModified !== null && $lastModified !== '' && preg_match('/^[\x21-\x7E\t ]{1,128}$/D', $lastModified) === 1) {
            $requestHeaders[] = 'If-Modified-Since: '.$lastModified;
        }

        $options = [
            CURLOPT_URL => $targetUrl,
            CURLOPT_HTTPGET => true,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_WRITEFUNCTION => $writeBody,
            CURLOPT_HEADERFUNCTION => $writeHeader,
            CURLOPT_HTTPHEADER => $requestHeaders,
            CURLOPT_USERAGENT => 'MyBB-MCP-CIMD',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_SSLVERSION => CURL_SSLVERSION_TLSv1_2,
            CURLOPT_PATH_AS_IS => true,
            CURLOPT_DISALLOW_USERNAME_IN_URL => true,
            CURLOPT_CONNECTTIMEOUT_MS => $this->connectTimeoutMs,
            CURLOPT_TIMEOUT_MS => $this->timeoutMs,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_PROXY => '',
            CURLOPT_NOPROXY => '*',
            CURLOPT_HTTPPROXYTUNNEL => false,
            CURLOPT_NETRC => false,
            CURLOPT_DNS_CACHE_TIMEOUT => 0,
            CURLOPT_FRESH_CONNECT => true,
            CURLOPT_FORBID_REUSE => true,
        ];

        if (@inet_pton($url->host()) === false) {
            $options[CURLOPT_RESOLVE] = [$this->resolveEntry($url, $addresses)];
        }

        try {
            if (!curl_setopt_array($handle, $options)) {
                throw new CimdTransportException('http_failed', 'The CIMD HTTP request could not be configured.');
            }

            $success = curl_exec($handle);
            $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
            $contentType = curl_getinfo($handle, CURLINFO_CONTENT_TYPE);
            if ($bodyTooLarge) {
                throw new CimdTransportException('response_too_large', 'The CIMD document exceeds 5 KiB.');
            }
            if ($headersTooLarge) {
                throw new CimdTransportException('response_headers_too_large', 'The CIMD response headers are too large.');
            }
            if ($success === false) {
                throw new CimdTransportException('http_failed', 'The CIMD HTTP request failed.');
            }
            if ($status === 304 && (($etag !== null && $etag !== '') || ($lastModified !== null && $lastModified !== ''))) {
                return new DocumentFetchResult(304, '', '', $this->cacheHeaders($headers));
            }
            if ($status !== 200) {
                throw new CimdTransportException('unexpected_http_status', 'The CIMD endpoint did not return HTTP 200.');
            }

            $normalizedContentType = JsonMediaType::normalize(is_string($contentType) ? $contentType : '');
            if (!JsonMediaType::isAllowed($normalizedContentType)) {
                throw new CimdTransportException('invalid_content_type', 'The CIMD endpoint did not return a JSON media type.');
            }

            return new DocumentFetchResult($status, $body, $normalizedContentType, $this->cacheHeaders($headers));
        } finally {
            curl_close($handle);
        }
    }

    /** @param list<string> $addresses */
    private function resolveEntry(ClientIdentifierUrl $url, array $addresses): string
    {
        $pinnedAddresses = array_map(
            static fn (string $address): string => str_contains($address, ':') ? '['.$address.']' : $address,
            $addresses,
        );

        return $url->host().':'.$url->port().':'.implode(',', $pinnedAddresses);
    }

    /**
     * Prevent response credentials and cookies from crossing the transport boundary.
     *
     * @param array<string, string> $headers
     * @return array<string, string>
     */
    private function cacheHeaders(array $headers): array
    {
        return array_intersect_key($headers, array_fill_keys(self::CACHE_HEADERS, true));
    }
}
