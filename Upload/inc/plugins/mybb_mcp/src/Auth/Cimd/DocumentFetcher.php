<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

interface DocumentFetcher
{
    public function fetch(ClientIdentifierUrl $url): DocumentFetchResult;
}
