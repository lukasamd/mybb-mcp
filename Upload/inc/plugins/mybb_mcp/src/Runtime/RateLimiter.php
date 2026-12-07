<?php

declare(strict_types=1);

namespace MybbMcp\Runtime;

use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class RateLimiter
{
    public function __construct(private readonly MybbDatabase $database)
    {
    }

    public function consume(string $bucket, int $limit, int $window = 60): bool
    {
        return $this->consumeWithRetryAfter($bucket, $limit, $window)['allowed'];
    }

    /** @return array{allowed: bool, retry_after: int} */
    public function consumeWithRetryAfter(string $bucket, int $limit, int $window = 60): array
    {
        $limit = max(1, $limit);
        $window = max(1, $window);
        $hash = hash('sha256', $bucket);
        $now = Clock::now();
        $start = intdiv($now, $window) * $window;
        $retryAfter = max(1, ($start + $window) - $now);
        $where = "bucket_hash='".$this->database->escape($hash)."'";
        $table = $this->database->table('rate_limits');

        if ($this->database->insertIgnore('rate_limits', ['bucket_hash' => $hash, 'window_start' => $start, 'request_count' => 1])) {
            return ['allowed' => true, 'retry_after' => 0];
        }

        for ($attempt = 0; $attempt < 3; ++$attempt) {
            $this->database->writeQuery(
                'UPDATE '.$table.' SET request_count=request_count+1 WHERE '.$where.' AND window_start='.$start.' AND request_count<'.$limit,
            );
            if ($this->database->affectedRows() === 1) {
                return ['allowed' => true, 'retry_after' => 0];
            }

            $row = $this->database->fetchOne($this->database->select('mcp_rate_limits', 'window_start,request_count', $where, ['limit' => 1]));
            if ($row === null) {
                if ($this->database->insertIgnore('rate_limits', ['bucket_hash' => $hash, 'window_start' => $start, 'request_count' => 1])) {
                    return ['allowed' => true, 'retry_after' => 0];
                }
                continue;
            }

            $existingStart = (int) $row['window_start'];
            if ($existingStart === $start) {
                if ((int) $row['request_count'] >= $limit) {
                    return ['allowed' => false, 'retry_after' => $retryAfter];
                }
                continue;
            }

            $this->database->update(
                'rate_limits',
                ['window_start' => $start, 'request_count' => 1],
                $where.' AND window_start='.$existingStart,
            );
            if ($this->database->affectedRows() === 1) {
                return ['allowed' => true, 'retry_after' => 0];
            }
        }

        return ['allowed' => false, 'retry_after' => $retryAfter];
    }
}
