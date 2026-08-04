<?php

declare(strict_types=1);

namespace MybbMcp\Support;

final class Random
{
    public static function token(int $bytes = 32): string
    {
        if ($bytes < 1) {
            throw new \InvalidArgumentException('Token length must be positive.');
        }

        return Base64Url::encode(random_bytes($bytes));
    }
}
