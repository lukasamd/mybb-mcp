<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class DocumentFetchResult
{
    /**
     * @param array<string, string> $headers Lower-case header names mapped to values.
     */
    public function __construct(
        public readonly int $status,
        public readonly string $body,
        public readonly string $contentType,
        public readonly array $headers,
    ) {
    }
}
