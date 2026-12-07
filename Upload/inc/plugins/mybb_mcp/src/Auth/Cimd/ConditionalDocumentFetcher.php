<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

interface ConditionalDocumentFetcher extends DocumentFetcher
{
    public function fetchConditional(
        ClientIdentifierUrl $url,
        ?string $etag = null,
        ?string $lastModified = null,
    ): DocumentFetchResult;
}
