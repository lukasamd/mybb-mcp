<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use Mcp\Exception\ToolCallException;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class IdempotencyStore
{
    private const IN_PROGRESS_TTL = 120;
    private const COMPLETED_TTL = 86400;

    public function __construct(private readonly MybbDatabase $database)
    {
    }

    /** @param callable(): array<string, mixed> $operation
     *  @return array<string, mixed>
     */
    public function execute(int $userId, string $tool, string $key, callable $operation, string $requestFingerprint = ''): array
    {
        return $this->executeWithStatus($userId, $tool, $key, $operation, $requestFingerprint)['result'];
    }

    /** @param callable(): array<string, mixed> $operation
     *  @return array{result: array<string, mixed>, replayed: bool}
     */
    public function executeWithStatus(int $userId, string $tool, string $key, callable $operation, string $requestFingerprint = ''): array
    {
        if (!preg_match('/^[A-Za-z0-9._:-]{8,128}$/D', $key)) {
            throw new ToolCallException('idempotency_key must contain 8-128 safe characters.');
        }

        $now = Clock::now();
        $hash = hash('sha256', $userId."\0".$tool."\0".$key);
        $where = "key_hash='".$this->database->escape($hash)."'";
        $row = $this->database->fetchOne($this->database->select('mcp_idempotency', 'request_hash,result_json,expires_at', $where, ['limit' => 1]));
        if ($row !== null && (int) $row['expires_at'] >= $now) {
            $this->assertFingerprintMatches($row, $requestFingerprint);
            $decoded = $this->decodeResult((string) $row['result_json']);
            if ($decoded !== null) {
                return ['result' => $decoded, 'replayed' => true];
            }
        }

        if ($row !== null && (int) $row['expires_at'] < $now) {
            $this->database->delete('idempotency', $where.' AND expires_at<'.$now);
        }

        $claimed = $this->database->insertIgnore('idempotency', [
            'key_hash' => $hash,
            'uid' => $userId,
            'tool_name' => $tool,
            'request_hash' => $requestFingerprint,
            'result_json' => '',
            'created_at' => $now,
            'expires_at' => $now + self::IN_PROGRESS_TTL,
        ]);
        if (!$claimed) {
            $current = $this->database->fetchOne($this->database->select('mcp_idempotency', 'request_hash,result_json,expires_at', $where, ['limit' => 1]));
            if ($current !== null) {
                $this->assertFingerprintMatches($current, $requestFingerprint);
                $decoded = $this->decodeResult((string) $current['result_json']);
                if ($decoded !== null) {
                    return ['result' => $decoded, 'replayed' => true];
                }
            }
            throw new ToolCallException('A request with this idempotency_key is already in progress.');
        }

        try {
            $result = $operation();
            $this->database->update('idempotency', [
                'result_json' => json_encode($result, JSON_THROW_ON_ERROR),
                'expires_at' => Clock::now() + self::COMPLETED_TTL,
            ], $where);
        } catch (\Throwable $exception) {
            $this->database->delete('idempotency', $where);
            throw $exception;
        }

        return ['result' => $result, 'replayed' => false];
    }

    /** @param array<string, mixed> $arguments */
    public static function fingerprint(array $arguments): string
    {
        return hash('sha256', json_encode($arguments, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** @param array<string, mixed> $row */
    private function assertFingerprintMatches(array $row, string $requestFingerprint): void
    {
        $stored = (string) ($row['request_hash'] ?? '');
        if ($requestFingerprint !== '' && $stored !== '' && !hash_equals($stored, $requestFingerprint)) {
            throw new ToolCallException('This idempotency_key was already used with different request arguments.');
        }
    }

    /** @return array<string, mixed>|null */
    private function decodeResult(string $resultJson): ?array
    {
        if ($resultJson === '') {
            return null;
        }
        $decoded = json_decode($resultJson, true);

        return is_array($decoded) ? $decoded : null;
    }
}
