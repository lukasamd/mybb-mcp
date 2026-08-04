<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use MybbMcp\Auth\UserContext;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class AuditLogger
{
    public function __construct(private readonly MybbDatabase $database)
    {
    }

    /** @param array<string, mixed> $metadata */
    public function log(UserContext $context, string $tool, string $status, array $metadata = []): void
    {
        $this->database->insert('audit', [
            'uid' => $context->userId,
            'client_id' => $context->clientId ?? '',
            'tool_name' => $tool,
            'status_value' => $status,
            'metadata_json' => json_encode($metadata, JSON_THROW_ON_ERROR),
            'ip_hash' => hash('sha256', get_ip()),
            'created_at' => Clock::now(),
        ]);
    }
}
