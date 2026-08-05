<?php

declare(strict_types=1);

namespace MybbMcp\Auth\Cimd;

final class JsonMediaType
{
    public static function normalize(string $contentType): string
    {
        return strtolower(trim(explode(';', $contentType, 2)[0]));
    }

    public static function isAllowed(string $contentType): bool
    {
        $normalized = self::normalize($contentType);

        return $normalized === 'application/json'
            || preg_match('/^application\/[a-z0-9!#$&^_.+-]+\+json$/D', $normalized) === 1;
    }
}
