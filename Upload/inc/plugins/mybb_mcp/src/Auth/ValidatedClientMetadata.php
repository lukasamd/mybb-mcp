<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

final class ValidatedClientMetadata
{
    /**
     * @param list<string> $redirectUris
     * @param list<string> $grantTypes
     * @param list<string> $scopes
     */
    public function __construct(
        public readonly string $name,
        public readonly array $redirectUris,
        public readonly array $grantTypes,
        public readonly array $scopes,
    ) {
    }
}
