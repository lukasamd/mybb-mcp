<?php

declare(strict_types=1);

namespace MybbMcp\Database;

final class SchemaInstaller
{
    private const TABLES = [
        'oauth_clients',
        'oauth_cimd_clients',
        'oauth_requests',
        'oauth_grants',
        'oauth_codes',
        'oauth_families',
        'oauth_access_tokens',
        'oauth_refresh_tokens',
        'sessions',
        'idempotency',
        'audit',
        'rate_limits',
    ];

    public function __construct(private readonly MybbDatabase $database)
    {
    }

    public function install(): void
    {
        foreach ($this->definitions() as $name => $columns) {
            if (!$this->database->tableExists($name)) {
                $this->create($name, $columns);
            }
        }

        $this->migrateColumns();
        $this->createIndexes();
    }

    public function uninstall(): void
    {
        foreach (array_reverse(self::TABLES) as $table) {
            if ($this->database->tableExists($table)) {
                $this->database->dropTable($table);
            }
        }
    }

    /** @return array<string, array<string, string>> */
    private function definitions(): array
    {
        return [
            'oauth_clients' => [
                'client_id' => 'varchar(80) PRIMARY KEY',
                'client_name' => 'varchar(128) NOT NULL',
                'redirect_uris' => 'text NOT NULL',
                'requested_scopes' => 'varchar(255) NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'last_used_at' => 'bigint NOT NULL DEFAULT 0',
                'revoked_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_cimd_clients' => [
                'client_key' => 'varchar(80) PRIMARY KEY',
                'client_id_url' => 'text NOT NULL',
                'metadata_json' => 'text NOT NULL',
                'metadata_hash' => 'char(64) NOT NULL',
                'pending_metadata_hash' => "char(64) NOT NULL DEFAULT ''",
                'etag' => "varchar(255) NOT NULL DEFAULT ''",
                'last_modified' => "varchar(128) NOT NULL DEFAULT ''",
                'fetched_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'last_used_at' => 'bigint NOT NULL DEFAULT 0',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_requests' => [
                'request_hash' => 'char(64) PRIMARY KEY',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'redirect_uri' => 'varchar(512) NOT NULL',
                'state_value' => 'varchar(512) NOT NULL',
                'scopes' => 'varchar(255) NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'code_challenge' => 'char(43) NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'used_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_grants' => [
                'grant_id' => 'char(64) PRIMARY KEY',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'uid' => 'bigint NOT NULL',
                'scopes' => 'varchar(255) NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'updated_at' => 'bigint NOT NULL DEFAULT 0',
                'revoked_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_codes' => [
                'code_hash' => 'char(64) PRIMARY KEY',
                'grant_id' => 'char(64) NOT NULL',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'uid' => 'bigint NOT NULL',
                'redirect_uri' => 'varchar(512) NOT NULL',
                'scopes' => 'varchar(255) NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'code_challenge' => 'char(43) NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'consumed_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_families' => [
                'family_id' => 'char(64) PRIMARY KEY',
                'grant_id' => 'char(64) NOT NULL',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'uid' => 'bigint NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'revoked_at' => 'bigint NOT NULL DEFAULT 0',
                'revoke_reason' => 'varchar(32) NOT NULL DEFAULT \'\'',
            ],
            'oauth_access_tokens' => [
                'token_hash' => 'char(64) PRIMARY KEY',
                'family_id' => 'char(64) NOT NULL',
                'grant_id' => 'char(64) NOT NULL',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'uid' => 'bigint NOT NULL',
                'scopes' => 'varchar(255) NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'issued_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'revoked_at' => 'bigint NOT NULL DEFAULT 0',
                'last_used_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'oauth_refresh_tokens' => [
                'token_hash' => 'char(64) PRIMARY KEY',
                'family_id' => 'char(64) NOT NULL',
                'grant_id' => 'char(64) NOT NULL',
                'client_id' => 'varchar(80) NOT NULL',
                'client_revision' => "char(64) NOT NULL DEFAULT ''",
                'uid' => 'bigint NOT NULL',
                'scopes' => 'varchar(255) NOT NULL',
                'resource_uri' => 'varchar(512) NOT NULL',
                'parent_hash' => 'char(64) NOT NULL DEFAULT \'\'',
                'issued_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
                'used_at' => 'bigint NOT NULL DEFAULT 0',
                'revoked_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'sessions' => [
                'session_id' => 'varchar(36) PRIMARY KEY',
                'owner_hash' => 'char(64) NOT NULL',
                'payload' => 'text NOT NULL',
                'updated_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'idempotency' => [
                'key_hash' => 'char(64) PRIMARY KEY',
                'uid' => 'bigint NOT NULL',
                'tool_name' => 'varchar(64) NOT NULL',
                'request_hash' => "char(64) NOT NULL DEFAULT ''",
                'result_json' => 'text NOT NULL',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
                'expires_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'audit' => [
                'audit_id' => 'bigint PRIMARY KEY',
                'uid' => 'bigint NOT NULL DEFAULT 0',
                'client_id' => 'varchar(80) NOT NULL DEFAULT \'\'',
                'tool_name' => 'varchar(64) NOT NULL',
                'status_value' => 'varchar(32) NOT NULL',
                'metadata_json' => 'text NOT NULL',
                'ip_hash' => 'char(64) NOT NULL DEFAULT \'\'',
                'created_at' => 'bigint NOT NULL DEFAULT 0',
            ],
            'rate_limits' => [
                'bucket_hash' => 'char(64) PRIMARY KEY',
                'window_start' => 'bigint NOT NULL DEFAULT 0',
                'request_count' => 'bigint NOT NULL DEFAULT 0',
            ],
        ];
    }

    /** @param array<string, string> $columns */
    private function create(string $name, array $columns): void
    {
        if ($name === 'audit') {
            if ($this->database->type() === 'pgsql') {
                $columns['audit_id'] = 'bigserial PRIMARY KEY';
            } elseif ($this->database->type() === 'sqlite') {
                $columns['audit_id'] = 'integer PRIMARY KEY AUTOINCREMENT';
            } else {
                $columns['audit_id'] = 'bigint unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY';
            }
        }

        $sql = 'CREATE TABLE '.$this->database->table($name).' ('.implode(', ', array_map(
            static fn (string $column, string $definition): string => $column.' '.$definition,
            array_keys($columns),
            $columns,
        )).')';

        if (!in_array($this->database->type(), ['pgsql', 'sqlite'], true)) {
            $sql .= ' ENGINE=InnoDB '.$this->database->buildCreateTableCollation();
        }

        $this->database->query($sql);
    }

    private function createIndexes(): void
    {
        $indexes = [
            ['oauth_clients', 'oauth_clients_expiry', 'last_used_at, revoked_at'],
            ['oauth_cimd_clients', 'oauth_cimd_clients_expiry', 'expires_at, last_used_at'],
            ['oauth_requests', 'oauth_requests_client', 'client_id, client_revision, used_at'],
            ['oauth_grants', 'oauth_grants_user', 'uid, client_id, client_revision, revoked_at'],
            ['oauth_grants', 'oauth_grants_client', 'client_id, client_revision, revoked_at'],
            ['oauth_codes', 'oauth_codes_expiry', 'expires_at'],
            ['oauth_codes', 'oauth_codes_client', 'client_id, client_revision, consumed_at'],
            ['oauth_families', 'oauth_families_grant', 'grant_id, revoked_at'],
            ['oauth_families', 'oauth_families_client', 'client_id, client_revision, revoked_at'],
            ['oauth_access_tokens', 'oauth_access_family', 'family_id, expires_at'],
            ['oauth_access_tokens', 'oauth_access_client', 'client_id, client_revision, revoked_at'],
            ['oauth_refresh_tokens', 'oauth_refresh_family', 'family_id, expires_at'],
            ['oauth_refresh_tokens', 'oauth_refresh_client', 'client_id, client_revision, revoked_at'],
            ['sessions', 'mcp_sessions_owner', 'owner_hash, updated_at'],
            ['idempotency', 'mcp_idempotency_expiry', 'expires_at'],
            ['audit', 'mcp_audit_created', 'created_at'],
        ];

        foreach ($indexes as [$table, $index, $columns]) {
            $prefixed = in_array($this->database->type(), ['pgsql', 'sqlite'], true)
                ? TABLE_PREFIX.$index
                : $index;
            if (!$this->database->indexExists($table, $prefixed) && !$this->database->indexExists($table, $index)) {
                $this->database->query('CREATE INDEX '.$prefixed.' ON '.$this->database->table($table).' ('.$columns.')');
            }
        }
    }

    private function migrateColumns(): void
    {
        if (!$this->database->columnExists('oauth_cimd_clients', 'pending_metadata_hash')) {
            $this->database->addColumn('oauth_cimd_clients', 'pending_metadata_hash', "char(64) NOT NULL DEFAULT ''");
        }
        if (!$this->database->columnExists('oauth_cimd_clients', 'etag')) {
            $this->database->addColumn('oauth_cimd_clients', 'etag', "varchar(255) NOT NULL DEFAULT ''");
        }
        if (!$this->database->columnExists('oauth_cimd_clients', 'last_modified')) {
            $this->database->addColumn('oauth_cimd_clients', 'last_modified', "varchar(128) NOT NULL DEFAULT ''");
        }
        if (!$this->database->columnExists('idempotency', 'request_hash')) {
            $this->database->addColumn('idempotency', 'request_hash', "char(64) NOT NULL DEFAULT ''");
        }
        foreach (['oauth_requests', 'oauth_grants', 'oauth_codes', 'oauth_families', 'oauth_access_tokens', 'oauth_refresh_tokens'] as $table) {
            if (!$this->database->columnExists($table, 'client_revision')) {
                $this->database->addColumn($table, 'client_revision', "char(64) NOT NULL DEFAULT ''");
            }
        }
    }
}
