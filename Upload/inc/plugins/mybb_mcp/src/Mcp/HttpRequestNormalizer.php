<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Psr\Http\Message\ServerRequestInterface;

final class HttpRequestNormalizer
{
    public static function normalizeHost(ServerRequestInterface $request): ServerRequestInterface
    {
        $uri = $request->getUri();
        $host = $uri->getHost();
        if ($host === '') {
            return $request;
        }

        $port = $uri->getPort();

        return $request->withHeader('Host', $host.($port === null ? '' : ':'.$port));
    }
}
