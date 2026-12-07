<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use Mcp\Exception\ToolCallException;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\RateLimiter;
use MybbMcp\Support\Cursor;

final class ForumTools
{
    public function __construct(
        private readonly ForumAccess $access,
        private readonly ?MybbDatabase $database = null,
        private readonly bool $isGuest = false,
    ) {
    }

    /** @return array<string, mixed> */
    public function listForums(?string $cursor = null, int $limit = 20): array
    {
        global $db;

        $position = Cursor::decode($cursor);
        $afterOrder = isset($position['disporder']) ? (int) $position['disporder'] : null;
        $afterFid = (int) ($position['fid'] ?? 0);
        $limit = Formats::limit($limit);
        $ids = $this->access->listableForumIds();
        $counts = [];
        if ($ids !== []) {
            $query = $db->simple_select('forums', 'fid,threads,posts', 'fid IN ('.implode(',', $ids).')');
            while ($row = $db->fetch_array($query)) {
                $counts[(int) $row['fid']] = ['threads' => (int) $row['threads'], 'posts' => (int) $row['posts']];
            }
        }

        $entries = [];
        foreach ($ids as $fid) {
            $forum = $this->access->forum($fid, false);
            $entries[] = [
                'fid' => $fid,
                'disporder' => (int) ($forum['disporder'] ?? 0),
                'forum' => $forum,
            ];
        }
        usort($entries, static fn (array $a, array $b): int => ($a['disporder'] <=> $b['disporder']) ?: ($a['fid'] <=> $b['fid']));

        $items = [];
        $hasMore = false;
        foreach ($entries as $entry) {
            $fid = $entry['fid'];
            $disporder = $entry['disporder'];
            if ($afterOrder !== null) {
                if ($disporder < $afterOrder || ($disporder === $afterOrder && $fid <= $afterFid)) {
                    continue;
                }
            } elseif ($afterFid > 0 && $fid <= $afterFid) {
                continue;
            }

            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $forum = $entry['forum'];
            $items[] = [
                'id' => $fid,
                'parent_id' => (int) ($forum['pid'] ?? 0) ?: null,
                'disporder' => $disporder,
                'name' => (string) $forum['name'],
                'description' => (string) ($forum['description'] ?? ''),
                'type' => (string) $forum['type'] === 'c' ? 'category' : 'forum',
                'can_post_threads' => $this->access->canPostThreads($fid),
                'thread_count' => $counts[$fid]['threads'] ?? 0,
                'post_count' => $counts[$fid]['posts'] ?? 0,
                'url' => Formats::url(get_forum_link($fid)),
            ];
        }

        $last = end($items);

        return [
            'items' => $items,
            'next_cursor' => $hasMore && is_array($last)
                ? Cursor::encode(['disporder' => (int) $last['disporder'], 'fid' => (int) $last['id']])
                : null,
        ];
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
        $query = $db->simple_select('threads t', 't.*', $where, $order->queryOptions() + ['limit' => $limit + 1]);
        $items = [];
        $lastThread = null;
        $hasMore = false;
        while ($thread = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->threadSummary($thread);
            $lastThread = $thread;
        }

        return [
            'items' => $items,
            'sort' => $sort,
            'direction' => $direction,
            'next_cursor' => $hasMore && is_array($lastThread) ? Cursor::encode($order->cursorPayload($lastThread)) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function searchThreads(string $queryText, string $searchIn = 'titles', ?int $forumId = null, string $sort = 'last_post', string $direction = 'desc', ?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;

        if (empty($mybb->usergroup['cansearch'])) {
            throw new ToolCallException('This account is not allowed to search the board.');
        }
        $queryText = trim($queryText);
        $minimumLength = max(2, min(20, (int) ($mybb->settings['minsearchword'] ?? 3)));
        $queryLength = my_strlen($queryText);
        if ($queryLength < $minimumLength || $queryLength > 100) {
            throw new ToolCallException('The search query must contain between '.$minimumLength.' and 100 characters.');
        }
        if (!in_array($searchIn, ['titles', 'titles_and_posts'], true)) {
            throw new ToolCallException('The requested search mode is not supported.');
        }
        if ($this->isGuest && $searchIn === 'titles_and_posts' && !Settings::publicBodySearchEnabled()) {
            throw new ToolCallException('Full post-body search is disabled on the public endpoint. Use search_in="titles" or authenticate.');
        }
        $this->enforceSearchLimits();

        $forumIds = $this->access->searchableForumIds();
        if ($forumId !== null) {
            $this->access->forum($forumId);
            if (!in_array($forumId, $forumIds, true)) {
                throw new ToolCallException('The forum cannot be searched.');
            }
            $forumIds = [$forumId];
        }
        if ($forumIds === []) {
            return ['items' => [], 'query' => $queryText, 'search_in' => $searchIn, 'sort' => $sort, 'direction' => $direction, 'next_cursor' => null];
        }

        $order = new ThreadOrder($sort, $direction);
        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $like = Formats::likeOperator($db);
        $pattern = "'%".$db->escape_string_like($queryText)."%'";
        $matches = 't.subject '.$like.' '.$pattern;
        if ($searchIn === 'titles_and_posts') {
            $matches = '('.$matches.' OR EXISTS (SELECT p.pid FROM '.TABLE_PREFIX.'posts p WHERE p.tid=t.tid AND '.$this->access->visibleWhere('p').' AND p.message '.$like.' '.$pattern.'))';
        }

        $where = $this->access->threadScopeWhere($forumIds, 't').' AND t.closed NOT LIKE \'moved|%\' AND '.$this->access->visibleWhere('t').' AND '.$matches;
        $where .= $order->cursorWhere($position, static fn (string $value): string => $db->escape_string($value));
        $result = $db->simple_select('threads t', 't.*', $where, $order->queryOptions() + ['limit' => $limit + 1]);
        $items = [];
        $lastThread = null;
        $hasMore = false;
        while ($thread = $db->fetch_array($result)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->threadSummary($thread);
            $lastThread = $thread;
        }

        return [
            'items' => $items,
            'query' => $queryText,
            'search_in' => $searchIn,
            'sort' => $sort,
            'direction' => $direction,
            'next_cursor' => $hasMore && is_array($lastThread) ? Cursor::encode($order->cursorPayload($lastThread)) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function getThread(int $thread_id): array
    {
        return $this->threadSummary($this->access->thread($thread_id));
    }

    /** @return array<string, mixed> */
    public function listPosts(
        int $thread_id,
        ?string $cursor = null,
        int $limit = 20,
        string $direction = 'asc',
        ?string $since = null,
        string $format = 'mycode',
    ): array {
        global $db;

        if (!in_array($direction, ['asc', 'desc'], true)) {
            throw new ToolCallException('direction must be either asc or desc.');
        }
        $format = $this->assertFormat($format);

        $thread = $this->access->thread($thread_id);
        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $where = 'p.tid='.(int) $thread['tid'].' AND '.$this->access->visibleWhere('p');

        if ($since !== null && trim($since) !== '') {
            $sinceTs = Formats::parseTimestamp($since);
            if ($sinceTs === null) {
                throw new ToolCallException('since must be a valid ISO-8601 date or Unix timestamp.');
            }
            $where .= ' AND p.dateline>='.$sinceTs;
        }

        if ($position !== []) {
            if (isset($position['dateline'], $position['pid'])) {
                if (($position['direction'] ?? 'asc') !== $direction) {
                    throw new ToolCallException('The pagination cursor does not match the requested post sort direction.');
                }
                $cDateline = (int) $position['dateline'];
                $cPid = (int) $position['pid'];
                if ($cPid <= 0) {
                    throw new ToolCallException('The pagination cursor is invalid.');
                }
                $cmp = $direction === 'desc' ? '<' : '>';
                $where .= ' AND (p.dateline'.$cmp.$cDateline.' OR (p.dateline='.$cDateline.' AND p.pid'.$cmp.$cPid.'))';
            } elseif (isset($position['pid']) && $direction === 'asc') {
                $where .= ' AND p.pid>'.(int) $position['pid'];
            } else {
                throw new ToolCallException('The pagination cursor is invalid.');
            }
        }

        $sqlDir = strtoupper($direction);
        $query = $db->simple_select('posts p', 'p.*', $where, [
            'order_by' => 'p.dateline '.$sqlDir.', p.pid',
            'order_dir' => $sqlDir,
            'limit' => $limit + 1,
        ]);

        $items = [];
        $lastRow = null;
        $hasMore = false;
        while ($post = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->post($post, $format);
            $lastRow = $post;
        }

        return [
            'items' => $items,
            'direction' => $direction,
            'next_cursor' => $hasMore && is_array($lastRow)
                ? Cursor::encode(['dateline' => (int) $lastRow['dateline'], 'pid' => (int) $lastRow['pid'], 'direction' => $direction])
                : null,
        ];
    }

    /** @return array<string, mixed> */
    public function getPost(int $post_id, string $format = 'mycode'): array
    {
        return $this->post($this->access->post($post_id), $this->assertFormat($format));
    }

    /** @return array<string, mixed> */
    public function listAnnouncements(?int $forum_id = null, ?string $cursor = null, int $limit = 20, string $format = 'mycode'): array
    {
        global $db;

        $format = $this->assertFormat($format);
        $position = Cursor::decode($cursor);
        $before = (int) ($position['aid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);

        $fids = [-1];
        if ($forum_id !== null) {
            $this->access->forum($forum_id, false);
            $fids[] = $forum_id;
        } else {
            $fids = array_merge($fids, $this->access->listableForumIds());
        }
        $fids = array_values(array_unique(array_map('intval', $fids)));

        $now = defined('TIME_NOW') ? (int) TIME_NOW : time();
        $where = 'a.fid IN ('.implode(',', $fids).') AND a.aid<'.$before.' AND a.startdate<='.$now.' AND (a.enddate=0 OR a.enddate>='.$now.')';
        $query = $db->query(
            'SELECT a.*, u.username FROM '.TABLE_PREFIX.'announcements a'
            .' LEFT JOIN '.TABLE_PREFIX.'users u ON (u.uid=a.uid)'
            .' WHERE '.$where
            .' ORDER BY a.aid DESC LIMIT '.($limit + 1),
        );

        $items = [];
        $lastId = null;
        $hasMore = false;
        while ($row = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $aid = (int) $row['aid'];
            $item = [
                'id' => $aid,
                'forum_id' => (int) $row['fid'] === -1 ? null : (int) $row['fid'],
                'is_global' => (int) $row['fid'] === -1,
                'subject' => (string) $row['subject'],
                'author_id' => (int) $row['uid'],
                'author' => (string) ($row['username'] ?? ''),
                'starts_at' => Formats::date($row['startdate']),
                'ends_at' => Formats::date($row['enddate']),
            ];
            if ($format === 'plain_text') {
                $item['message_text'] = Formats::stripMyCode((string) $row['message']);
            } else {
                $item['message_mycode'] = (string) $row['message'];
            }
            $items[] = $item;
            $lastId = $aid;
        }

        return [
            'items' => $items,
            'next_cursor' => $hasMore && $lastId !== null ? Cursor::encode(['aid' => $lastId]) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function getBoardStats(): array
    {
        global $cache, $mybb;

        $stats = is_object($cache) && method_exists($cache, 'read') ? $cache->read('stats') : [];
        if (!is_array($stats)) {
            $stats = [];
        }

        return [
            'board_name' => (string) ($mybb->settings['bbname'] ?? ''),
            'board_url' => rtrim((string) ($mybb->settings['bburl'] ?? ''), '/'),
            'total_threads' => (int) ($stats['numthreads'] ?? 0),
            'total_posts' => (int) ($stats['numposts'] ?? 0),
            'total_users' => (int) ($stats['numusers'] ?? 0),
            'newest_member' => (string) ($stats['lastusername'] ?? ''),
            'accessible_forums' => count($this->access->readableForumIds()),
        ];
    }

    /** @return array<string, mixed> */
    public function listThreadPrefixes(?int $forum_id = null): array
    {
        if ($forum_id !== null) {
            $this->access->forum($forum_id, false);
        }

        return ['items' => $this->access->availablePrefixes($forum_id)];
    }

    /** @return array<string, mixed> */
    public function getUser(int $user_id): array
    {
        global $db, $mybb;

        if (empty($mybb->usergroup['canviewprofiles'])) {
            throw new ToolCallException('This account is not allowed to view member profiles.');
        }

        $query = $db->simple_select(
            'users',
            'uid,username,usergroup,displaygroup,usertitle,regdate,lastactive,postnum,threadnum,website,avatar',
            'uid='.(int) $user_id,
            ['limit' => 1],
        );
        $user = $db->fetch_array($query);
        if (!is_array($user) || (int) ($user['uid'] ?? 0) !== $user_id) {
            throw new ToolCallException('The user does not exist.');
        }

        return $this->publicUser($user);
    }

    /** @return array<string, mixed> */
    public function searchUsers(string $queryText, ?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;

        if (empty($mybb->usergroup['canviewprofiles']) || empty($mybb->usergroup['canviewmemberlist'])) {
            throw new ToolCallException('This account is not allowed to search members.');
        }
        $queryText = trim($queryText);
        if (my_strlen($queryText) < 2 || my_strlen($queryText) > 80) {
            throw new ToolCallException('The user search query must contain between 2 and 80 characters.');
        }
        $this->enforceSearchLimits();

        $position = Cursor::decode($cursor);
        $afterUid = (int) ($position['uid'] ?? 0);
        $limit = Formats::limit($limit);
        $like = Formats::likeOperator($db);
        $pattern = "'%".$db->escape_string_like($queryText)."%'";
        $where = 'username '.$like.' '.$pattern.' AND uid>'.$afterUid;
        $result = $db->simple_select(
            'users',
            'uid,username,usergroup,displaygroup,usertitle,regdate,lastactive,postnum,threadnum,website,avatar',
            $where,
            ['order_by' => 'uid', 'order_dir' => 'ASC', 'limit' => $limit + 1],
        );

        $items = [];
        $lastUid = null;
        $hasMore = false;
        while ($user = $db->fetch_array($result)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->publicUser($user);
            $lastUid = (int) $user['uid'];
        }

        return [
            'items' => $items,
            'query' => $queryText,
            'next_cursor' => $hasMore && $lastUid !== null ? Cursor::encode(['uid' => $lastUid]) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function listUserThreads(int $user_id, ?string $cursor = null, int $limit = 20, string $sort = 'last_post', string $direction = 'desc'): array
    {
        global $db;

        $forumIds = $this->access->readableForumIds();
        if ($forumIds === []) {
            return ['items' => [], 'user_id' => $user_id, 'sort' => $sort, 'direction' => $direction, 'next_cursor' => null];
        }

        $order = new ThreadOrder($sort, $direction);
        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $where = 't.uid='.(int) $user_id
            .' AND '.$this->access->threadScopeWhere($forumIds, 't')
            ." AND t.closed NOT LIKE 'moved|%'"
            .' AND '.$this->access->visibleWhere('t')
            .$order->cursorWhere($position, static fn (string $value): string => $db->escape_string($value));

        $result = $db->simple_select('threads t', 't.*', $where, $order->queryOptions() + ['limit' => $limit + 1]);
        $items = [];
        $lastThread = null;
        $hasMore = false;
        while ($thread = $db->fetch_array($result)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->threadSummary($thread);
            $lastThread = $thread;
        }

        return [
            'items' => $items,
            'user_id' => $user_id,
            'sort' => $sort,
            'direction' => $direction,
            'next_cursor' => $hasMore && is_array($lastThread) ? Cursor::encode($order->cursorPayload($lastThread)) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function listUserPosts(int $user_id, ?string $cursor = null, int $limit = 20, string $format = 'mycode'): array
    {
        global $db;

        $format = $this->assertFormat($format);
        $forumIds = $this->access->readableForumIds();
        if ($forumIds === []) {
            return ['items' => [], 'user_id' => $user_id, 'next_cursor' => null];
        }

        $position = Cursor::decode($cursor);
        $limit = Formats::limit($limit);
        $cursorWhere = '';
        if ($position !== []) {
            $cDateline = (int) ($position['dateline'] ?? 0);
            $cPid = (int) ($position['pid'] ?? 0);
            if ($cPid <= 0) {
                throw new ToolCallException('The pagination cursor is invalid.');
            }
            $cursorWhere = ' AND (p.dateline<'.$cDateline.' OR (p.dateline='.$cDateline.' AND p.pid<'.$cPid.'))';
        }

        $where = 'p.uid='.(int) $user_id
            .' AND '.$this->access->threadScopeWhere($forumIds, 't')
            ." AND t.closed NOT LIKE 'moved|%'"
            .' AND '.$this->access->visibleWhere('t')
            .' AND '.$this->access->visibleWhere('p')
            .$cursorWhere;

        $query = $db->query(
            'SELECT p.* FROM '.TABLE_PREFIX.'posts p'
            .' INNER JOIN '.TABLE_PREFIX.'threads t ON (t.tid=p.tid)'
            .' WHERE '.$where
            .' ORDER BY p.dateline DESC, p.pid DESC LIMIT '.($limit + 1),
        );

        $items = [];
        $lastRow = null;
        $hasMore = false;
        while ($post = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $items[] = $this->post($post, $format);
            $lastRow = $post;
        }

        return [
            'items' => $items,
            'user_id' => $user_id,
            'next_cursor' => $hasMore && is_array($lastRow)
                ? Cursor::encode(['dateline' => (int) $lastRow['dateline'], 'pid' => (int) $lastRow['pid']])
                : null,
        ];
    }

    private function enforceSearchLimits(): void
    {
        global $mybb;

        $database = $this->database;
        if ($database === null) {
            if (!isset($GLOBALS['db']) || !is_object($GLOBALS['db'])) {
                return;
            }
            $database = MybbDatabase::fromGlobals();
        }
        if (!$database->tableExists('rate_limits')) {
            return;
        }

        $limiter = new RateLimiter($database);
        $identity = get_ip().':'.(int) ($mybb->user['uid'] ?? 0);
        if (!$limiter->consume('search:'.$identity, Settings::searchLimit(), 60)) {
            throw new ToolCallException('The search rate limit has been exceeded. Please wait before searching again.');
        }

        $floodSeconds = (int) ($mybb->settings['searchfloodtime'] ?? 0);
        $bypassFlood = !empty($mybb->usergroup['issupermod']) || !empty($mybb->usergroup['cancp']);
        if ($floodSeconds > 0 && !$bypassFlood) {
            if (!$limiter->consume('search-flood:'.$identity, 1, $floodSeconds)) {
                throw new ToolCallException('Please wait '.$floodSeconds.' seconds between searches.');
            }
        }
    }

    private function assertFormat(string $format): string
    {
        if (!in_array($format, ['mycode', 'plain_text'], true)) {
            throw new ToolCallException('format must be either mycode or plain_text.');
        }

        return $format;
    }

    /** @param array<string, mixed> $thread
     *  @return array<string, mixed>
     */
    private function threadSummary(array $thread): array
    {
        $prefixId = (int) ($thread['prefix'] ?? 0);

        return [
            'id' => (int) $thread['tid'],
            'forum_id' => (int) $thread['fid'],
            'prefix_id' => $prefixId > 0 ? $prefixId : null,
            'prefix' => $prefixId > 0 ? $this->access->threadPrefixName($prefixId) : null,
            'subject' => (string) $thread['subject'],
            'author_id' => (int) $thread['uid'],
            'author' => (string) $thread['username'],
            'first_post_id' => (int) ($thread['firstpost'] ?? 0),
            'closed' => !empty($thread['closed']),
            'sticky' => !empty($thread['sticky']),
            'has_poll' => (int) ($thread['poll'] ?? 0) > 0,
            'created_at' => Formats::date($thread['dateline']),
            'last_post_at' => Formats::date($thread['lastpost']),
            'last_poster' => (string) ($thread['lastposter'] ?? ''),
            'reply_count' => (int) $thread['replies'],
            'view_count' => (int) $thread['views'],
            'url' => Formats::url(get_thread_link((int) $thread['tid'])),
        ];
    }

    /** @param array<string, mixed> $post
     *  @return array<string, mixed>
     */
    private function post(array $post, string $format = 'mycode'): array
    {
        $result = [
            'id' => (int) $post['pid'],
            'thread_id' => (int) $post['tid'],
            'forum_id' => (int) $post['fid'],
            'reply_to_post_id' => (int) ($post['replyto'] ?? 0) ?: null,
            'subject' => (string) ($post['subject'] ?? ''),
            'author_id' => (int) $post['uid'],
            'author' => (string) ($post['username'] ?? ''),
            'created_at' => Formats::date($post['dateline']),
            'edited_at' => Formats::date($post['edittime'] ?? 0),
            'url' => Formats::url(get_post_link((int) $post['pid'], (int) $post['tid'])),
        ];
        if ($format === 'plain_text') {
            $result['message_text'] = Formats::stripMyCode((string) $post['message']);
        } else {
            $result['message_mycode'] = (string) $post['message'];
        }

        return $result;
    }

    /** @param array<string, mixed> $user
     *  @return array<string, mixed>
     */
    private function publicUser(array $user): array
    {
        $uid = (int) $user['uid'];

        return [
            'id' => $uid,
            'username' => (string) $user['username'],
            'display_name' => strip_tags(format_name((string) $user['username'], (int) ($user['usergroup'] ?? 2), (int) ($user['displaygroup'] ?? 0))),
            'user_title' => (string) ($user['usertitle'] ?? ''),
            'registered_at' => Formats::date($user['regdate'] ?? 0),
            'last_active_at' => Formats::date($user['lastactive'] ?? 0),
            'post_count' => (int) ($user['postnum'] ?? 0),
            'thread_count' => (int) ($user['threadnum'] ?? 0),
            'website' => (string) ($user['website'] ?? ''),
            'profile_url' => Formats::url(get_profile_link($uid)),
        ];
    }
}
