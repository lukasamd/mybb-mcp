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
        return in_array($redirectUri, $this->redirectUris, true);
    }
}
