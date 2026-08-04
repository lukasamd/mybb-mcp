<?php

declare(strict_types=1);

namespace MybbMcp\Support;

final class Clock
{
    public static function now(): int
    {
        return defined('TIME_NOW') ? (int) TIME_NOW : time();
    }

    public static function iso8601(int|string $timestamp): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', (int) $timestamp);
    }
}

