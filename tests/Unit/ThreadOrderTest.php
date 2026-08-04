<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use Mcp\Exception\ToolCallException;
use MybbMcp\Mybb\ThreadOrder;
use PHPUnit\Framework\TestCase;

final class ThreadOrderTest extends TestCase
{
    public function testLastPostDescendingUsesStableThreadIdTieBreaker(): void
    {
        $order = new ThreadOrder('last_post', 'desc');

        self::assertSame(
            ['order_by' => 't.lastpost DESC, t.tid', 'order_dir' => 'DESC'],
            $order->queryOptions(),
        );
        self::assertSame(
            ' AND (t.lastpost<1234 OR (t.lastpost=1234 AND t.tid<99))',
            $order->cursorWhere(['sort' => 'last_post', 'direction' => 'desc', 'value' => 1234, 'tid' => 99], static fn (string $value): string => addslashes($value)),
        );
    }

    public function testSubjectCursorIsEscaped(): void
    {
        $order = new ThreadOrder('subject', 'asc');

        self::assertSame(
            " AND (t.subject>'O\\'Brien' OR (t.subject='O\\'Brien' AND t.tid>7))",
            $order->cursorWhere(['sort' => 'subject', 'direction' => 'asc', 'value' => "O'Brien", 'tid' => 7], static fn (string $value): string => addslashes($value)),
        );
    }

    public function testCursorMustMatchSortOrder(): void
    {
        $this->expectException(ToolCallException::class);

        (new ThreadOrder('created', 'desc'))->cursorWhere(
            ['sort' => 'last_post', 'direction' => 'desc', 'value' => 1, 'tid' => 1],
            static fn (string $value): string => $value,
        );
    }
}
