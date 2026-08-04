<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

final class Formats
{
    public static function date(int|string|null $timestamp): ?string
    {
        $value = (int) $timestamp;

        return $value > 0 ? gmdate('c', $value) : null;
    }

    public static function limit(int $limit): int
    {
        return max(1, min(50, $limit));
    }

    public static function url(string $path): string
    {
        global $mybb;

        if (preg_match('#^https?://#i', $path) === 1) {
            return $path;
        }

        return rtrim((string) $mybb->settings['bburl'], '/').'/'.ltrim($path, '/');
    }
}
