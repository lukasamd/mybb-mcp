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
        $hash = hash('sha256', $bucket);
        $now = Clock::now();
        $start = intdiv($now, $window) * $window;
        $where = "bucket_hash='".$this->database->escape($hash)."'";
        $row = $this->database->fetchOne($this->database->select('mcp_rate_limits', '*', $where, ['limit' => 1]));

        if ($row === null) {
            if ($this->database->insertIgnore('rate_limits', ['bucket_hash' => $hash, 'window_start' => $start, 'request_count' => 1])) {
                return true;
            }
            $row = $this->database->fetchOne($this->database->select('mcp_rate_limits', '*', $where, ['limit' => 1]));
            if ($row === null) {
                return false;
            }
        }

        $count = (int) $row['request_count'];
        if ((int) $row['window_start'] !== $start) {
            $this->database->update('rate_limits', ['window_start' => $start, 'request_count' => 1], $where);
            return true;
        }
        if ($count >= $limit) {
            return false;
        }

        $this->database->update('rate_limits', ['request_count' => $count + 1], $where.' AND request_count='.$count);
        return $this->database->affectedRows() === 1;
    }
}
