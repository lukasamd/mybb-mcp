<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use Mcp\Exception\ToolCallException;

final class ThreadOrder
{
    /** @var array<string, array{column: string, field: string, numeric: bool}> */
    private const SORTS = [
        'last_post' => ['column' => 't.lastpost', 'field' => 'lastpost', 'numeric' => true],
        'created' => ['column' => 't.dateline', 'field' => 'dateline', 'numeric' => true],
        'subject' => ['column' => 't.subject', 'field' => 'subject', 'numeric' => false],
        'replies' => ['column' => 't.replies', 'field' => 'replies', 'numeric' => true],
        'views' => ['column' => 't.views', 'field' => 'views', 'numeric' => true],
    ];

    private string $column;
    private string $field;
    private bool $numeric;

    public function __construct(private readonly string $sort, private readonly string $direction)
    {
        if (!isset(self::SORTS[$sort]) || !in_array($direction, ['asc', 'desc'], true)) {
            throw new ToolCallException('The requested thread sort order is not supported.');
        }

        $this->column = self::SORTS[$sort]['column'];
        $this->field = self::SORTS[$sort]['field'];
        $this->numeric = self::SORTS[$sort]['numeric'];
    }

    /** @return array{order_by: string, order_dir: string} */
    public function queryOptions(): array
    {
        return [
            'order_by' => $this->column.' '.strtoupper($this->direction).', t.tid',
            'order_dir' => strtoupper($this->direction),
        ];
    }

    /** @param array<string, mixed> $position
     *  @param callable(string): string $escape
     */
    public function cursorWhere(array $position, callable $escape): string
    {
        if ($position === []) {
            return '';
        }
        if (($position['sort'] ?? null) !== $this->sort || ($position['direction'] ?? null) !== $this->direction || !isset($position['tid'], $position['value'])) {
            throw new ToolCallException('The pagination cursor does not match the requested thread sort order.');
        }

        $tid = (int) $position['tid'];
        if ($tid <= 0) {
            throw new ToolCallException('The pagination cursor is invalid.');
        }

        $value = $this->numeric
            ? (string) (int) $position['value']
            : "'".$escape((string) $position['value'])."'";
        $comparison = $this->direction === 'desc' ? '<' : '>';

        return ' AND ('.$this->column.$comparison.$value.' OR ('.$this->column.'='.$value.' AND t.tid'.$comparison.$tid.'))';
    }

    /** @param array<string, mixed> $thread
     *  @return array{sort: string, direction: string, value: int|string, tid: int}
     */
    public function cursorPayload(array $thread): array
    {
        return [
            'sort' => $this->sort,
            'direction' => $this->direction,
            'value' => $this->numeric ? (int) $thread[$this->field] : (string) $thread[$this->field],
            'tid' => (int) $thread['tid'],
        ];
    }
}
