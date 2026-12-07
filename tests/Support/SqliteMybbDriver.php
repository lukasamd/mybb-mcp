<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Support;

final class SqliteMybbDriver
{
    public string $type = 'sqlite';
    private \PDO $pdo;
    private int $lastAffected = 0;

    public function __construct()
    {
        $this->pdo = new \PDO('sqlite::memory:');
        $this->pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
    }

    public function pdo(): \PDO
    {
        return $this->pdo;
    }

    public function escape_string(string $value): string
    {
        return str_replace("'", "''", $value);
    }

    public function escape_string_like(string $value): string
    {
        $escaped = str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $value);

        return $this->escape_string($escaped);
    }

    public function query(string $sql): \PDOStatement
    {
        $stmt = $this->pdo->query($sql);
        if ($stmt === false) {
            throw new \RuntimeException('SQLite query failed: '.$sql);
        }

        return $stmt;
    }

    public function write_query(string $sql): bool
    {
        $count = $this->pdo->exec($sql);
        if ($count === false) {
            throw new \RuntimeException('SQLite write_query failed: '.$sql);
        }
        $this->lastAffected = $count;

        return true;
    }

    /** @param array<string, mixed> $options */
    public function simple_select(string $table, string $fields = '*', string $where = '', array $options = []): \PDOStatement
    {
        $sql = 'SELECT '.$fields.' FROM '.TABLE_PREFIX.$table;
        if ($where !== '') {
            $sql .= ' WHERE '.$where;
        }
        if (!empty($options['group_by'])) {
            $sql .= ' GROUP BY '.(string) $options['group_by'];
        }
        if (!empty($options['order_by'])) {
            $sql .= ' ORDER BY '.(string) $options['order_by'];
            if (!empty($options['order_dir'])) {
                $sql .= ' '.(string) $options['order_dir'];
            }
        }
        if (isset($options['limit'])) {
            $sql .= ' LIMIT '.(int) $options['limit'];
        }

        return $this->query($sql);
    }

    /** @param array<string, mixed> $data */
    public function insert_query(string $table, array $data): int
    {
        $columns = implode(',', array_keys($data));
        $values = implode(',', array_map(fn (mixed $v): string => is_int($v) || is_float($v) ? (string) $v : "'".(string) $v."'", array_values($data)));
        $this->write_query('INSERT INTO '.TABLE_PREFIX.$table.' ('.$columns.') VALUES ('.$values.')');

        return (int) $this->pdo->lastInsertId();
    }

    /** @param array<string, mixed> $data */
    public function update_query(string $table, array $data, string $where = ''): bool
    {
        $sets = [];
        foreach ($data as $column => $value) {
            $sets[] = $column.'='.(is_int($value) || is_float($value) ? (string) $value : "'".(string) $value."'");
        }
        $sql = 'UPDATE '.TABLE_PREFIX.$table.' SET '.implode(', ', $sets);
        if ($where !== '') {
            $sql .= ' WHERE '.$where;
        }

        return $this->write_query($sql);
    }

    public function delete_query(string $table, string $where = ''): bool
    {
        $sql = 'DELETE FROM '.TABLE_PREFIX.$table;
        if ($where !== '') {
            $sql .= ' WHERE '.$where;
        }

        return $this->write_query($sql);
    }

    /** @return array<string, mixed>|false */
    public function fetch_array(\PDOStatement $query): array|false
    {
        $row = $query->fetch(\PDO::FETCH_ASSOC);

        return is_array($row) ? $row : false;
    }

    public function fetch_field(\PDOStatement $query, string $field): mixed
    {
        $row = $this->fetch_array($query);

        return is_array($row) && array_key_exists($field, $row) ? $row[$field] : false;
    }

    public function affected_rows(): int
    {
        return $this->lastAffected;
    }

    public function table_exists(string $table): bool
    {
        $stmt = $this->query("SELECT name FROM sqlite_master WHERE type='table' AND name='".$this->escape_string(TABLE_PREFIX.$table)."' LIMIT 1");

        return $this->fetch_array($stmt) !== false;
    }

    public function field_exists(string $field, string $table): bool
    {
        $stmt = $this->query('PRAGMA table_info('.TABLE_PREFIX.$table.')');
        while ($row = $this->fetch_array($stmt)) {
            if (($row['name'] ?? null) === $field) {
                return true;
            }
        }

        return false;
    }

    public function add_column(string $table, string $column, string $definition): bool
    {
        return $this->write_query('ALTER TABLE '.TABLE_PREFIX.$table.' ADD COLUMN '.$column.' '.$definition);
    }

    public function drop_table(string $table): bool
    {
        return $this->write_query('DROP TABLE IF EXISTS '.TABLE_PREFIX.$table);
    }

    public function build_create_table_collation(): string
    {
        return '';
    }
}
