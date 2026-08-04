<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

final class OAuthException extends \RuntimeException
{
    public function __construct(
        public readonly string $error,
        string $description,
        public readonly int $status = 400,
    ) {
        parent::__construct($description);
    }

    /** @return array{error: string, error_description: string} */
    public function payload(): array
    {
        return ['error' => $this->error, 'error_description' => $this->getMessage()];
    }
}

