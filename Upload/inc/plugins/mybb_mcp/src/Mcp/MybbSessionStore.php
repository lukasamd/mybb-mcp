<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Mcp\Server\Session\SessionStoreInterface;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;
use Symfony\Component\Uid\Uuid;

final class MybbSessionStore implements SessionStoreInterface
{
    public function __construct(
        private readonly MybbDatabase $database,
        private readonly string $ownerHash,
        private readonly int $ttl = 3600,
    ) {
    }

    public function exists(Uuid $id): bool
    {
        $query = $this->database->select('mcp_sessions', 'session_id', $this->where($id).' AND updated_at>='.(Clock::now() - $this->ttl), ['limit' => 1]);

        return $this->database->fetchOne($query) !== null;
    }

    public function read(Uuid $id): string|false
    {
        $query = $this->database->select('mcp_sessions', 'payload,updated_at', $this->where($id), ['limit' => 1]);
        $row = $this->database->fetchOne($query);
        if ($row === null || (int) $row['updated_at'] < Clock::now() - $this->ttl) {
            $this->destroy($id);
            return false;
        }

        return (string) $row['payload'];
    }

    public function write(Uuid $id, string $data): bool
    {
        $escaped = $this->database->escape($id->toRfc4122());
        $query = $this->database->select('mcp_sessions', 'session_id', "session_id='".$escaped."' AND owner_hash='".$this->database->escape($this->ownerHash)."'", ['limit' => 1]);
        if ($this->database->fetchOne($query) === null) {
            if (!$this->database->insertIgnore('sessions', ['session_id' => $id->toRfc4122(), 'owner_hash' => $this->ownerHash, 'payload' => $data, 'updated_at' => Clock::now()])) {
                $this->database->update('sessions', ['payload' => $data, 'updated_at' => Clock::now()], "session_id='".$escaped."' AND owner_hash='".$this->database->escape($this->ownerHash)."'");
            }
        } else {
            $this->database->update('sessions', ['payload' => $data, 'updated_at' => Clock::now()], "session_id='".$escaped."'");
        }

        return true;
    }

    public function destroy(Uuid $id): bool
    {
        $this->database->delete('sessions', $this->where($id));

        return true;
    }

    /** @return list<Uuid> */
    public function gc(): array
    {
        $query = $this->database->select('mcp_sessions', 'session_id', 'updated_at<'.(Clock::now() - $this->ttl));
        $deleted = [];
        foreach ($this->database->fetchAll($query) as $row) {
            try {
                $deleted[] = Uuid::fromString((string) $row['session_id']);
            } catch (\Throwable) {
            }
        }
        $this->database->delete('sessions', 'updated_at<'.(Clock::now() - $this->ttl));

        return $deleted;
    }

    private function where(Uuid $id): string
    {
        return "session_id='".$this->database->escape($id->toRfc4122())."' AND owner_hash='".$this->database->escape($this->ownerHash)."'";
    }
}
