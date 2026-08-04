<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use Mcp\Exception\ToolCallException;
use MybbMcp\Support\Cursor;
use PHPUnit\Framework\TestCase;

final class CursorTest extends TestCase
{
    public function testRoundTrip(): void
    {
        $position = ['sort' => 'last_post', 'value' => 123, 'tid' => 9];

        self::assertSame($position, Cursor::decode(Cursor::encode($position)));
    }

    public function testOversizedCursorIsRejectedBeforeDecoding(): void
    {
        $this->expectException(ToolCallException::class);

        Cursor::decode(str_repeat('a', 2049));
    }
}
