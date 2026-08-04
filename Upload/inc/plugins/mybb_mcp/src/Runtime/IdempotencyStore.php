<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use Mcp\Exception\ToolCallException;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class IdempotencyStore
{
    public function __construct(private readonly MybbDatabase $database)
    {
    }

    /** @param callable(): array<string, mixed> $operation
     *  @return array<string, mixed>
     */
    public function execute(int $userId, string $tool, string $key, callable $operation): array
    {
        if (!preg_match('/^[A-Za-z0-9._:-]{8,128}$/', $key)) {
            throw new ToolCallException('idempotency_key must contain 8-128 safe characters.');
        }

        $hash = hash('sha256', $userId."\0".$tool."\0".$key);
        $where = "key_hash='".$this->database->escape($hash)."'";
        $row = $this->database->fetchOne($this->database->select('mcp_idempotency', 'result_json,expires_at', $where, ['limit' => 1]));
        if ($row !== null && (int) $row['expires_at'] >= Clock::now() && (string) $row['result_json'] !== '') {
            $decoded = json_decode((string) $row['result_json'], true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }

        if ($row !== null && (int) $row['expires_at'] < Clock::now()) {
            $this->database->delete('idempotency', $where);
        }
        $claimed = $this->database->insertIgnore('idempotency', [
            'key_hash' => $hash,
            'uid' => $userId,
            'tool_name' => $tool,
            'result_json' => '',
            'created_at' => Clock::now(),
            'expires_at' => Clock::now() + 86400,
        ]);
        if (!$claimed) {
            $current = $this->database->fetchOne($this->database->select('mcp_idempotency', 'result_json,expires_at', $where, ['limit' => 1]));
            if ($current !== null && (string) $current['result_json'] !== '') {
                $decoded = json_decode((string) $current['result_json'], true);
                if (is_array($decoded)) {
                    return $decoded;
                }
            }
            throw new ToolCallException('A request with this idempotency_key is already in progress.');
        }

        try {
            $result = $operation();
            $this->database->update('idempotency', ['result_json' => json_encode($result, JSON_THROW_ON_ERROR)], $where);
        } catch (\Throwable $exception) {
            $this->database->delete('idempotency', $where);
            throw $exception;
        }

        return $result;
    }
}
