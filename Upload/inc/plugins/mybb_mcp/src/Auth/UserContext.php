<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use Mcp\Exception\ToolCallException;

final class UserContext
{
    /** @param list<string> $scopes */
    public function __construct(
        public readonly int $userId,
        public readonly array $scopes,
        public readonly ?string $clientId = null,
        public readonly ?string $tokenId = null,
    ) {
    }

    public static function guest(): self
    {
        return new self(0, ['forum:read']);
    }

    public function isGuest(): bool
    {
        return $this->userId === 0;
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    public function requireScope(string $scope): void
    {
        if (!$this->hasScope($scope)) {
            throw new ToolCallException('The connected application has not been granted the required scope: '.$scope.'.');
        }
    }
}

