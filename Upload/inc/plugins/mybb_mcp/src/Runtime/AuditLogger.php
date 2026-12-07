<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use MybbMcp\Auth\JweKeyRing;
use MybbMcp\Auth\JweKeyStore;
use MybbMcp\Auth\UserContext;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class AuditLogger
{
    public function __construct(
        private readonly MybbDatabase $database,
        private readonly ?string $hmacKey = null,
    ) {
    }

    /** @param array<string, mixed> $metadata */
    public function log(UserContext $context, string $tool, string $status, array $metadata = []): void
    {
        $this->logEvent($context->userId, $context->clientId ?? '', $tool, $status, $metadata);
    }

    /** @param array<string, mixed> $metadata */
    public function logEvent(int $userId, string $clientId, string $tool, string $status, array $metadata = []): void
    {
        $this->database->insert('audit', [
            'uid' => $userId,
            'client_id' => $clientId,
            'tool_name' => $tool,
            'status_value' => $status,
            'metadata_json' => json_encode($metadata, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'ip_hash' => $this->hashIp((string) get_ip()),
            'created_at' => Clock::now(),
        ]);
    }

    private function hashIp(string $ip): string
    {
        $key = $this->resolveHmacKey();
        if ($key !== null) {
            return hash_hmac('sha256', $ip, $key);
        }

        return hash('sha256', $ip);
    }

    private function resolveHmacKey(): ?string
    {
        if ($this->hmacKey !== null && $this->hmacKey !== '') {
            return hash_hmac('sha256', 'mybb-mcp-audit-ip-v1', $this->hmacKey, true);
        }

        try {
            $ring = JweKeyStore::fromGlobals()->load();

            return hash_hmac('sha256', 'mybb-mcp-audit-ip-v1', $ring->activeKey(JweKeyRing::ACCESS), true);
        } catch (\Throwable) {
            return null;
        }
    }
}
