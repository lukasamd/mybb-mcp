<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use Mcp\Exception\ToolCallException;

final class ForumAccess
{
    /** @var array<int, array<string, mixed>>|null */
    private ?array $forums = null;

    /** @return list<int> */
    public function readableForumIds(): array
    {
        $ids = [];
        foreach ($this->forums() as $fid => $forum) {
            if ((string) ($forum['type'] ?? '') === 'f' && $this->isReadable($fid)) {
                $ids[] = $fid;
            }
        }

        return $ids;
    }

    /** @return list<int> */
    public function listableForumIds(): array
    {
        $ids = [];
        foreach ($this->forums() as $fid => $forum) {
            if ($this->isVisible($fid) && !empty(forum_permissions($fid)['canview'])) {
                $ids[] = $fid;
            }
        }

        return $ids;
    }

    /** @return list<int> */
    public function searchableForumIds(): array
    {
        $ids = [];
        foreach ($this->readableForumIds() as $fid) {
            if (empty($this->forums()[$fid]['unsearchable'])) {
                $ids[] = $fid;
            }
        }

        return $ids;
    }

    /** @return array<string, mixed> */
    public function forum(int $fid, bool $threads = true): array
    {
        $forum = $this->forums()[$fid] ?? null;
        if ($forum === null || !$this->isVisible($fid)) {
            throw new ToolCallException('The forum does not exist or is not accessible.');
        }
        $permissions = forum_permissions($fid);
        if (empty($permissions['canview']) || ($threads && (empty($permissions['canviewthreads']) || (string) ($forum['type'] ?? '') !== 'f'))) {
            throw new ToolCallException('The forum does not exist or is not accessible.');
        }

        return $forum;
    }

    /** @return array<string, mixed> */
    public function thread(int $tid): array
    {
        global $db, $mybb;

        $query = $db->simple_select('threads', '*', 'tid='.(int) $tid.' AND closed NOT LIKE \'moved|%\'', ['limit' => 1]);
        $thread = $db->fetch_array($query);
        if (!is_array($thread) || (int) ($thread['tid'] ?? 0) !== $tid) {
            throw new ToolCallException('The thread does not exist or is not accessible.');
        }
        $this->forum((int) $thread['fid']);
        $permissions = forum_permissions((int) $thread['fid']);
        if (!empty($permissions['canonlyviewownthreads']) && (int) $thread['uid'] !== (int) $mybb->user['uid'] && !is_moderator((int) $thread['fid'])) {
            throw new ToolCallException('The thread does not exist or is not accessible.');
        }
        if (!$this->visible('threads', $thread)) {
            throw new ToolCallException('The thread does not exist or is not accessible.');
        }

        return $thread;
    }

    /** @return array<string, mixed> */
    public function post(int $pid): array
    {
        global $db;

        $query = $db->simple_select('posts', '*', 'pid='.(int) $pid, ['limit' => 1]);
        $post = $db->fetch_array($query);
        if (!is_array($post) || (int) ($post['pid'] ?? 0) !== $pid) {
            throw new ToolCallException('The post does not exist or is not accessible.');
        }
        $this->thread((int) $post['tid']);
        if (!$this->visible('posts', $post)) {
            throw new ToolCallException('The post does not exist or is not accessible.');
        }

        return $post;
    }

    public function visibleWhere(string $alias): string
    {
        return get_visible_where($alias);
    }

    /** @return array<int, array<string, mixed>> */
    private function forums(): array
    {
        global $cache;

        if ($this->forums !== null) {
            return $this->forums;
        }
        $cached = $cache->read('forums');
        if (!is_array($cached)) {
            $cache->update_forums();
            $cached = $cache->read('forums');
        }
        $this->forums = [];
        foreach ($cached ?: [] as $fid => $forum) {
            if (is_array($forum)) {
                $this->forums[(int) $fid] = $forum;
            }
        }

        return $this->forums;
    }

    private function isReadable(int $fid): bool
    {
        if (!$this->isVisible($fid)) {
            return false;
        }
        $permissions = forum_permissions($fid);

        return !empty($permissions['canview']) && !empty($permissions['canviewthreads']);
    }

    private function isVisible(int $fid): bool
    {
        $visited = [];
        while ($fid > 0 && !isset($visited[$fid])) {
            $visited[$fid] = true;
            $forum = $this->forums()[$fid] ?? null;
            if ($forum === null || (int) ($forum['active'] ?? 0) !== 1 || trim((string) ($forum['password'] ?? '')) !== '') {
                return false;
            }
            $fid = (int) ($forum['pid'] ?? 0);
        }

        return true;
    }

    /** @param array<string, mixed> $row */
    private function visible(string $table, array $row): bool
    {
        global $db;

        $id = $table === 'threads' ? 'tid' : 'pid';
        $query = $db->simple_select($table, $id, $id.'='.(int) $row[$id].' AND '.$this->visibleWhere(''), ['limit' => 1]);

        return (int) $db->fetch_field($query, $id) === (int) $row[$id];
    }
}
