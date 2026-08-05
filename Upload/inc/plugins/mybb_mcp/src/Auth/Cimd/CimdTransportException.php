<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class CimdTransportException extends \RuntimeException
{
    public function __construct(
        public readonly string $reason,
        string $message,
        ?\Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }
}
