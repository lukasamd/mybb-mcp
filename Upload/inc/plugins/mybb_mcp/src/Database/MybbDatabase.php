<?php

declare(strict_types=1);

namespace MybbMcp\Database;

final class MybbDatabase
{
    public function __construct(private readonly object $db)
    {
    }

    public static function fromGlobals(): self
    {
        global $db;

        if (!is_object($db)) {
            throw new \RuntimeException('The MyBB database driver is not available.');
        }

        return new self($db);
    }

    public function table(string $name): string
    {
        return TABLE_PREFIX.'mcp_'.$name;
    }

    public function type(): string
    {
        return (string) $this->driver()->type;
    }

    public function escape(string $value): string
    {
        return $this->driver()->escape_string($value);
    }

    /** @phpstan-impure
     *  @param array<string, mixed> $data
     */
    public function insert(string $table, array $data): int
    {
        $columns = implode(',', array_keys($data));
        $this->driver()->write_query('INSERT INTO '.$this->table($table).' ('.$columns.') VALUES ('.$this->values($data).')');

        return $this->affectedRows();
    }

    /** @phpstan-impure
     *  @param array<string, mixed> $data
     */
    public function insertIgnore(string $table, array $data): bool
    {
        $columns = implode(',', array_keys($data));
        $values = $this->values($data);
        $target = $this->table($table);
        $sql = match ($this->type()) {
            'pgsql' => 'INSERT INTO '.$target.' ('.$columns.') VALUES ('.$values.') ON CONFLICT DO NOTHING',
            'sqlite' => 'INSERT OR IGNORE INTO '.$target.' ('.$columns.') VALUES ('.$values.')',
            default => 'INSERT IGNORE INTO '.$target.' ('.$columns.') VALUES ('.$values.')',
        };
        $this->driver()->write_query($sql);

        return $this->affectedRows() === 1;
    }

    /** @phpstan-impure
     *  @param array<string, mixed> $data
     */
    public function update(string $table, array $data, string $where): bool
    {
        return (bool) $this->driver()->update_query('mcp_'.$table, $this->prepare($data), $where);
    }

    /** @phpstan-impure */
    public function delete(string $table, string $where): bool
    {
        return (bool) $this->driver()->delete_query('mcp_'.$table, $where);
    }

    /** @param array<string, mixed> $options */
    public function select(string $table, string $fields = '*', string $where = '', array $options = []): mixed
    {
        return $this->driver()->simple_select($table, $fields, $where, $options);
    }

    /** @return array<string, mixed>|null */
    public function fetchOne(mixed $query): ?array
    {
        $row = $this->driver()->fetch_array($query);

        return is_array($row) ? $row : null;
    }

    /** @return list<array<string, mixed>> */
    public function fetchAll(mixed $query): array
    {
        $rows = [];
        while ($row = $this->driver()->fetch_array($query)) {
            $rows[] = $row;
        }

        return $rows;
    }

    public function query(string $sql): mixed
    {
        return $this->driver()->query($sql);
    }

    /** @phpstan-impure */
    public function writeQuery(string $sql): mixed
    {
        return $this->driver()->write_query($sql);
    }

    public function buildCreateTableCollation(): string
    {
        return method_exists($this->db, 'build_create_table_collation')
            ? (string) $this->driver()->build_create_table_collation()
            : '';
    }

    /** @phpstan-impure */
    public function affectedRows(): int
    {
        return method_exists($this->db, 'affected_rows') ? (int) $this->driver()->affected_rows() : 0;
    }

    public function tableExists(string $name): bool
    {
        return (bool) $this->driver()->table_exists('mcp_'.$name);
    }

    public function indexExists(string $table, string $index): bool
    {
        if ($this->type() === 'sqlite') {
            $query = $this->query(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='".$this->escape($this->table($table))."' AND name='".$this->escape($index)."' LIMIT 1",
            );

            return $this->fetchOne($query) !== null;
        }
        if ($this->type() === 'pgsql') {
            $query = $this->query("SELECT indexname FROM pg_indexes WHERE tablename='".$this->escape($this->table($table))."' AND indexname='".$this->escape($index)."' LIMIT 1");

            return $this->fetchOne($query) !== null;
        }

        return (bool) $this->driver()->index_exists('mcp_'.$table, $index);
    }

    public function columnExists(string $table, string $column): bool
    {
        return (bool) $this->driver()->field_exists($column, 'mcp_'.$table);
    }

    public function addColumn(string $table, string $column, string $definition): void
    {
        $this->driver()->add_column('mcp_'.$table, $column, $definition);
    }

    public function dropTable(string $name): void
    {
        $this->driver()->drop_table('mcp_'.$name);
    }

    /**
     * MyBB 1.8 database drivers share a runtime API but do not implement a
     * common typed interface. Keep that dynamic boundary isolated here.
     */
    private function driver(): mixed
    {
        return $this->db;
    }

    /** @param array<string, mixed> $data
     *  @return array<string, mixed>
     */
    private function prepare(array $data): array
    {
        foreach ($data as $column => $value) {
            if (is_string($value)) {
                $data[$column] = $this->escape($value);
            }
        }

        return $data;
    }

    /** @param array<string, mixed> $data */
    private function values(array $data): string
    {
        return implode(',', array_map(function (mixed $value): string {
            if ($value === null) {
                return 'NULL';
            }
            if (is_int($value) || is_float($value)) {
                return (string) $value;
            }

            return "'".$this->escape((string) $value)."'";
        }, array_values($data)));
    }
}
