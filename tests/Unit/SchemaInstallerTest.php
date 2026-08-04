<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Database\MybbDatabase;
use MybbMcp\Database\SchemaInstaller;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SchemaInstallerTest extends TestCase
{
    /** @return iterable<string, array{string, string, string}> */
    public static function databases(): iterable
    {
        yield 'MySQL' => ['mysqli', 'AUTO_INCREMENT', 'ENGINE=InnoDB'];
        yield 'PostgreSQL' => ['pgsql', 'bigserial', 'CREATE INDEX'];
        yield 'SQLite' => ['sqlite', 'AUTOINCREMENT', 'CREATE INDEX'];
    }

    #[DataProvider('databases')]
    public function testPortableSchemaGeneration(string $type, string $auditMarker, string $commonMarker): void
    {
        if (!defined('TABLE_PREFIX')) {
            define('TABLE_PREFIX', 'mybb_');
        }
        $driver = new RecordingDatabase($type);
        $GLOBALS['db'] = $driver;
        (new SchemaInstaller(new MybbDatabase($driver)))->install();
        $sql = implode("\n", $driver->queries);

        self::assertStringContainsString('mybb_mcp_oauth_clients', $sql);
        self::assertStringContainsString('mybb_mcp_sessions', $sql);
        self::assertStringContainsString('owner_hash', $sql);
        self::assertStringContainsString($auditMarker, $sql);
        self::assertStringContainsString($commonMarker, $sql);
    }

    public function testDatabaseWrapperEscapesInsertedStrings(): void
    {
        if (!defined('TABLE_PREFIX')) {
            define('TABLE_PREFIX', 'mybb_');
        }
        $driver = new RecordingDatabase('mysqli');
        (new MybbDatabase($driver))->insert('oauth_clients', ['client_id' => "client'quoted", 'created_at' => 1]);

        self::assertStringContainsString("'client\\'quoted'", (string) end($driver->queries));
    }

    public function testExistingIndexesAreNotCreatedAgain(): void
    {
        $driver = new RecordingDatabase('mysqli', indexesExist: true);
        $GLOBALS['db'] = $driver;

        (new SchemaInstaller(new MybbDatabase($driver)))->install();

        self::assertStringNotContainsString('CREATE INDEX', implode("\n", $driver->queries));
    }

    public function testUnexpectedIndexCreationErrorsAreNotSuppressed(): void
    {
        $driver = new RecordingDatabase('mysqli', failOnIndexCreation: true);
        $GLOBALS['db'] = $driver;
        $this->expectException(\RuntimeException::class);

        (new SchemaInstaller(new MybbDatabase($driver)))->install();
    }
}

final class RecordingDatabase
{
    /** @var list<string> */
    public array $queries = [];

    public function __construct(
        public string $type,
        private readonly bool $indexesExist = false,
        private readonly bool $failOnIndexCreation = false,
    )
    {
    }

    public function table_exists(string $table): bool { return false; }
    public function index_exists(string $table, string $index): bool { return $this->indexesExist; }
    public function query(string $sql): bool
    {
        if ($this->failOnIndexCreation && str_starts_with($sql, 'CREATE INDEX')) {
            throw new \RuntimeException('Simulated index creation failure.');
        }
        $this->queries[] = $sql;
        return true;
    }
    public function write_query(string $sql): bool { $this->queries[] = $sql; return true; }
    public function fetch_array(mixed $query): mixed { return false; }
    public function escape_string(string $value): string { return str_replace("'", "\\'", $value); }
    public function affected_rows(): int { return 1; }
    public function build_create_table_collation(): string { return 'DEFAULT CHARSET=utf8mb4'; }
}
