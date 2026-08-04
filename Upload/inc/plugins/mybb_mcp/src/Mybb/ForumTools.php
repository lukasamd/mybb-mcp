<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use MybbMcp\Support\Cursor;

final class ForumTools
{
    public function __construct(private readonly ForumAccess $access)
    {
    }

    /** @return array<string, mixed> */
    public function listForums(?string $cursor = null, int $limit = 20): array
    {
        global $db;

        $position = Cursor::decode($cursor);
        $after = (int) ($position['fid'] ?? 0);
        $limit = Formats::limit($limit);
        $items = [];
        $ids = $this->access->listableForumIds();
        sort($ids);
        $counts = [];
        if ($ids !== []) {
            $query = $db->simple_select('forums', 'fid,threads,posts', 'fid IN ('.implode(',', $ids).')');
            while ($row = $db->fetch_array($query)) {
                $counts[(int) $row['fid']] = ['threads' => (int) $row['threads'], 'posts' => (int) $row['posts']];
            }
        }
        foreach ($ids as $fid) {
            if ($fid <= $after) {
                continue;
            }
            $forum = $this->access->forum($fid, false);
            $items[] = [
                'id' => $fid,
                'parent_id' => (int) $forum['pid'] ?: null,
                'name' => (string) $forum['name'],
                'description' => (string) $forum['description'],
                'type' => (string) $forum['type'] === 'c' ? 'category' : 'forum',
                'thread_count' => $counts[$fid]['threads'] ?? 0,
                'post_count' => $counts[$fid]['posts'] ?? 0,
                'url' => Formats::url(get_forum_link($fid)),
            ];
            if (count($items) === $limit) {
                break;
            }
        }

        $last = end($items);
        return ['items' => $items, 'next_cursor' => $last && count($items) === $limit ? Cursor::encode(['fid' => $last['id']]) : null];
    }

    /** @return array<string, mixed> */
    public function listThreads(int $forum_id, ?string $cursor = null, int $limit = 20, string $sort = 'last_post', string $direction = 'desc'): array
    {
        global $db, $mybb;

        $this->access->forum($forum_id);
        $order = new ThreadOrder($sort, $direction);
        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $permissions = forum_permissions($forum_id);
        $where = 't.fid='.$forum_id." AND t.closed NOT LIKE 'moved|%' AND ".$this->access->visibleWhere('t');
        if (!empty($permissions['canonlyviewownthreads']) && !is_moderator($forum_id)) {
            $where .= ' AND t.uid='.(int) $mybb->user['uid'];
        }
        $where .= $order->cursorWhere($position, static fn (string $value): string => $db->escape_string($value));
        $query = $db->simple_select('threads t', 't.*', $where, $order->queryOptions() + ['limit' => $limit]);
        $items = [];
        $lastThread = null;
        while ($thread = $db->fetch_array($query)) {
            $items[] = $this->threadSummary($thread);
            $lastThread = $thread;
        }

        return [
            'items' => $items,
            'sort' => $sort,
            'direction' => $direction,
            'next_cursor' => is_array($lastThread) && count($items) === $limit ? Cursor::encode($order->cursorPayload($lastThread)) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function searchThreads(string $queryText, string $searchIn = 'titles', ?int $forumId = null, string $sort = 'last_post', string $direction = 'desc', ?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;

        if (empty($mybb->usergroup['cansearch'])) {
            throw new \Mcp\Exception\ToolCallException('This account is not allowed to search the board.');
        }
        $queryText = trim($queryText);
        $minimumLength = max(2, min(20, (int) ($mybb->settings['minsearchword'] ?? 3)));
        $queryLength = my_strlen($queryText);
        if ($queryLength < $minimumLength || $queryLength > 100) {
            throw new \Mcp\Exception\ToolCallException('The search query must contain between '.$minimumLength.' and 100 characters.');
        }
        if (!in_array($searchIn, ['titles', 'titles_and_posts'], true)) {
            throw new \Mcp\Exception\ToolCallException('The requested search mode is not supported.');
        }

        $forumIds = $this->access->searchableForumIds();
        if ($forumId !== null) {
            $this->access->forum($forumId);
            if (!in_array($forumId, $forumIds, true)) {
                throw new \Mcp\Exception\ToolCallException('The forum cannot be searched.');
            }
            $forumIds = [$forumId];
        }
        if ($forumIds === []) {
            return ['items' => [], 'query' => $queryText, 'search_in' => $searchIn, 'sort' => $sort, 'direction' => $direction, 'next_cursor' => null];
        }

        $order = new ThreadOrder($sort, $direction);
        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $pattern = "'%".$db->escape_string_like($queryText)."%'";
        $matches = 't.subject LIKE '.$pattern;
        if ($searchIn === 'titles_and_posts') {
            $matches = '('.$matches.' OR EXISTS (SELECT p.pid FROM '.TABLE_PREFIX.'posts p WHERE p.tid=t.tid AND '.$this->access->visibleWhere('p').' AND p.message LIKE '.$pattern.'))';
        }

        $where = $this->threadScopeWhere($forumIds).' AND t.closed NOT LIKE \'moved|%\' AND '.$this->access->visibleWhere('t').' AND '.$matches;
        $where .= $order->cursorWhere($position, static fn (string $value): string => $db->escape_string($value));
        $result = $db->simple_select('threads t', 't.*', $where, $order->queryOptions() + ['limit' => $limit]);
        $items = [];
        $lastThread = null;
        while ($thread = $db->fetch_array($result)) {
            $items[] = $this->threadSummary($thread);
            $lastThread = $thread;
        }

        return [
            'items' => $items,
            'query' => $queryText,
            'search_in' => $searchIn,
            'sort' => $sort,
            'direction' => $direction,
            'next_cursor' => is_array($lastThread) && count($items) === $limit ? Cursor::encode($order->cursorPayload($lastThread)) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function getThread(int $thread_id): array
    {
        $thread = $this->access->thread($thread_id);

        return $this->threadSummary($thread) + [
            'first_post_id' => (int) $thread['firstpost'],
            'closed' => !empty($thread['closed']),
            'sticky' => !empty($thread['sticky']),
        ];
    }

    /** @return array<string, mixed> */
    public function listPosts(int $thread_id, ?string $cursor = null, int $limit = 20): array
    {
        global $db;

        $thread = $this->access->thread($thread_id);
        $position = Cursor::decode($cursor);
        $after = (int) ($position['pid'] ?? 0);
        $limit = Formats::limit($limit);
        $where = 'p.tid='.(int) $thread['tid'].' AND p.pid>'.$after.' AND '.$this->access->visibleWhere('p');
        $query = $db->simple_select('posts p', 'p.*', $where, ['order_by' => 'p.pid', 'order_dir' => 'ASC', 'limit' => $limit]);
        $items = [];
        while ($post = $db->fetch_array($query)) {
            $items[] = $this->post($post);
        }
        $last = end($items);

        return ['items' => $items, 'next_cursor' => $last && count($items) === $limit ? Cursor::encode(['pid' => $last['id']]) : null];
    }

    /** @return array<string, mixed> */
    public function getPost(int $post_id): array
    {
        return $this->post($this->access->post($post_id));
    }

    /** @param list<int> $forumIds */
    private function threadScopeWhere(array $forumIds): string
    {
        global $mybb;

        $clauses = [];
        foreach ($forumIds as $forumId) {
            $clause = 't.fid='.(int) $forumId;
            $permissions = forum_permissions($forumId);
            if (!empty($permissions['canonlyviewownthreads']) && !is_moderator($forumId)) {
                $clause .= ' AND t.uid='.(int) $mybb->user['uid'];
            }
            $clauses[] = '('.$clause.')';
        }

        return '('.implode(' OR ', $clauses).')';
    }

    /** @param array<string, mixed> $thread
     *  @return array<string, mixed>
     */
    private function threadSummary(array $thread): array
    {
        return [
            'id' => (int) $thread['tid'],
            'forum_id' => (int) $thread['fid'],
            'subject' => (string) $thread['subject'],
            'author_id' => (int) $thread['uid'],
            'author' => (string) $thread['username'],
            'created_at' => Formats::date($thread['dateline']),
            'last_post_at' => Formats::date($thread['lastpost']),
            'last_poster' => (string) $thread['lastposter'],
            'reply_count' => (int) $thread['replies'],
            'view_count' => (int) $thread['views'],
            'url' => Formats::url(get_thread_link((int) $thread['tid'])),
        ];
    }

    /** @param array<string, mixed> $post
     *  @return array<string, mixed>
     */
    private function post(array $post): array
    {
        return [
            'id' => (int) $post['pid'],
            'thread_id' => (int) $post['tid'],
            'forum_id' => (int) $post['fid'],
            'reply_to_post_id' => (int) $post['replyto'] ?: null,
            'subject' => (string) $post['subject'],
            'author_id' => (int) $post['uid'],
            'author' => (string) $post['username'],
            'message_mycode' => (string) $post['message'],
            'created_at' => Formats::date($post['dateline']),
            'edited_at' => Formats::date($post['edittime']),
            'url' => Formats::url(get_post_link((int) $post['pid'], (int) $post['tid'])),
        ];
    }
}
