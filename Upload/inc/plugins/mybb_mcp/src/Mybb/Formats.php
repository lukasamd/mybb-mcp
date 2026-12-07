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

    public static function likeOperator(object $db): string
    {
        $type = property_exists($db, 'type') ? strtolower((string) $db->type) : '';

        return $type === 'pgsql' ? 'ILIKE' : 'LIKE';
    }

    public static function stripMyCode(string $mycode): string
    {
        $text = str_replace(["\r\n", "\r"], "\n", $mycode);
        // Convert [url=href]label[/url] to "label (href)" when distinct.
        $text = (string) preg_replace_callback(
            '/\[url=([^\]]+)\](.*?)\[\/url\]/is',
            static function (array $matches): string {
                $href = trim($matches[1], " \t\"'");
                $label = trim($matches[2]);

                return $label === '' || $label === $href ? $href : $label.' ('.$href.')';
            },
            $text,
        );
        // Convert [quote='author'...] to a clean header.
        $text = (string) preg_replace('/\[quote(?:=[^\]]*)?\]/i', "\n> ", $text);
        $text = (string) preg_replace('/\[\/quote\]/i', "\n", $text);
        $text = (string) preg_replace('/\[\*\]/', '- ', $text);
        // Strip remaining formatting BBCode tags while preserving inner text.
        $text = (string) preg_replace(
            '/\[\/?(?:b|i|u|s|color|size|font|align|list|url|img|email|code|php|hr|video|spoiler|hide)(?:=[^\]]*)?\]/i',
            '',
            $text,
        );
        $text = (string) preg_replace("/\n{3,}/", "\n\n", $text);

        return trim($text);
    }

    public static function parseTimestamp(int|string|null $value): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (is_int($value)) {
            return $value >= 0 ? $value : null;
        }
        $trimmed = trim($value);
        if (preg_match('/^\d+$/D', $trimmed) === 1) {
            return (int) $trimmed;
        }
        $parsed = strtotime($trimmed);

        return $parsed === false || $parsed < 0 ? null : $parsed;
    }
}
