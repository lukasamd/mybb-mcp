<?php

declare(strict_types=1);

namespace MybbMcp\Support;

use Mcp\Exception\ToolCallException;

final class Cursor
{
    /** @param array<string, int|string> $position */
    public static function encode(array $position): string
    {
        return Base64Url::encode(json_encode($position, JSON_THROW_ON_ERROR));
    }

    /** @return array<string, int|string> */
    public static function decode(?string $cursor): array
    {
        if ($cursor === null || $cursor === '') {
            return [];
        }
        if (strlen($cursor) > 2048) {
            throw new ToolCallException('The pagination cursor is invalid.');
        }

        $decoded = Base64Url::decode($cursor);
        if ($decoded === null) {
            throw new ToolCallException('The pagination cursor is invalid.');
        }

        try {
            $position = json_decode($decoded, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new ToolCallException('The pagination cursor is invalid.');
        }

        if (!is_array($position)) {
            throw new ToolCallException('The pagination cursor is invalid.');
        }

        foreach ($position as $key => $value) {
            if (!is_string($key) || (!is_int($value) && !is_string($value))) {
                throw new ToolCallException('The pagination cursor is invalid.');
            }
        }

        return $position;
    }
}
