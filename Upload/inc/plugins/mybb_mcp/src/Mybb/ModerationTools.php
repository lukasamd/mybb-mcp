<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use Mcp\Exception\ToolCallException;
use MybbMcp\Auth\UserContext;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\AuditLogger;
use MybbMcp\Runtime\IdempotencyStore;
use MybbMcp\Runtime\RateLimiter;
use MybbMcp\Support\Cursor;

final class ModerationTools
{
    private readonly IdempotencyStore $idempotency;
    private readonly AuditLogger $audit;
    private readonly RateLimiter $rateLimiter;

    public function __construct(
        private readonly UserContext $context,
        private readonly ForumAccess $access,
        MybbDatabase $database,
    ) {
        $this->idempotency = new IdempotencyStore($database);
        $this->audit = new AuditLogger($database);
        $this->rateLimiter = new RateLimiter($database);
    }

    /** @return array<string, mixed> */
    public function listUnapprovedThreads(?int $forum_id = null, ?string $cursor = null, int $limit = 20): array
    {
        global $db;

        $forumIds = $this->access->moderatableForumIds('canviewunapprove');
        if ($forum_id !== null) {
            if (!in_array($forum_id, $forumIds, true)) {
                throw new ToolCallException('This account cannot view unapproved threads in that forum.');
            }
            $forumIds = [$forum_id];
        }
        if ($forumIds === []) {
            return ['items' => [], 'next_cursor' => null];
        }

        $position = Cursor::decode($cursor);
        $before = (int) ($position['tid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);
        $where = 't.fid IN ('.implode(',', $forumIds).") AND t.visible=0 AND t.closed NOT LIKE 'moved|%' AND t.tid<".$before;
        $query = $db->simple_select('threads t', 't.*', $where, ['order_by' => 't.tid', 'order_dir' => 'DESC', 'limit' => $limit + 1]);

        $items = [];
        $lastId = null;
        $hasMore = false;
        while ($thread = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $tid = (int) $thread['tid'];
            $items[] = [
                'id' => $tid,
                'forum_id' => (int) $thread['fid'],
                'subject' => (string) $thread['subject'],
                'author_id' => (int) $thread['uid'],
                'author' => (string) $thread['username'],
                'created_at' => Formats::date($thread['dateline']),
                'url' => Formats::url(get_thread_link($tid)),
            ];
            $lastId = $tid;
        }

        return [
            'items' => $items,
            'next_cursor' => $hasMore && $lastId !== null ? Cursor::encode(['tid' => $lastId]) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function listUnapprovedPosts(?int $forum_id = null, ?int $thread_id = null, ?string $cursor = null, int $limit = 20): array
    {
        global $db;

        $forumIds = $this->access->moderatableForumIds('canviewunapprove');
        if ($forum_id !== null) {
            if (!in_array($forum_id, $forumIds, true)) {
                throw new ToolCallException('This account cannot view unapproved posts in that forum.');
            }
            $forumIds = [$forum_id];
        }
        if ($forumIds === []) {
            return ['items' => [], 'next_cursor' => null];
        }

        $position = Cursor::decode($cursor);
        $before = (int) ($position['pid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);
        $where = 'p.fid IN ('.implode(',', $forumIds).') AND p.visible=0 AND p.pid<'.$before;
        if ($thread_id !== null) {
            $where .= ' AND p.tid='.(int) $thread_id;
        }
        $query = $db->simple_select('posts p', 'p.*', $where, ['order_by' => 'p.pid', 'order_dir' => 'DESC', 'limit' => $limit + 1]);

        $items = [];
        $lastId = null;
        $hasMore = false;
        while ($post = $db->fetch_array($query)) {
            if (count($items) === $limit) {
                $hasMore = true;
                break;
            }
            $pid = (int) $post['pid'];
            $items[] = [
                'id' => $pid,
                'thread_id' => (int) $post['tid'],
                'forum_id' => (int) $post['fid'],
                'subject' => (string) ($post['subject'] ?? ''),
                'author_id' => (int) $post['uid'],
                'author' => (string) ($post['username'] ?? ''),
                'message_mycode' => (string) $post['message'],
                'created_at' => Formats::date($post['dateline']),
                'url' => Formats::url(get_post_link($pid, (int) $post['tid'])),
            ];
            $lastId = $pid;
        }

        return [
            'items' => $items,
            'next_cursor' => $hasMore && $lastId !== null ? Cursor::encode(['pid' => $lastId]) : null,
        ];
    }

    /** @return array<string, mixed> */
    public function moderateThread(int $thread_id, string $action, string $idempotency_key): array
    {
        $permission = match ($action) {
            'approve', 'unapprove' => 'canapproveunapprovethreads',
            'close', 'open' => 'canopenclosethreads',
            'stick', 'unstick' => 'canstickunstickthreads',
            default => throw new ToolCallException('Unsupported thread moderation action.'),
        };

        $thread = $this->access->thread($thread_id);
        $fid = (int) $thread['fid'];
        if (!is_moderator($fid, $permission)) {
            throw new ToolCallException('This account does not have moderator permission for that action.');
        }

        $fingerprint = IdempotencyStore::fingerprint(['thread_id' => $thread_id, 'action' => $action]);

        return $this->perform('moderate_thread', $idempotency_key, $fingerprint, function () use ($thread_id, $fid, $action): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/class_moderation.php';
            $moderation = new \Moderation();
            $ok = match ($action) {
                'approve' => $moderation->approve_threads([$thread_id]),
                'unapprove' => $moderation->unapprove_threads([$thread_id]),
                'close' => $moderation->close_threads([$thread_id]),
                'open' => $moderation->open_threads([$thread_id]),
                'stick' => $moderation->stick_threads([$thread_id]),
                'unstick' => $moderation->unstick_threads([$thread_id]),
            };
            if (!$ok) {
                throw new ToolCallException('The thread moderation action could not be completed.');
            }
            log_moderator_action(['fid' => $fid, 'tid' => $thread_id], 'MCP thread moderation: '.$action);

            return [
                'thread_id' => $thread_id,
                'action' => $action,
                'applied' => true,
                'url' => Formats::url(get_thread_link($thread_id)),
            ];
        });
    }

    /** @return array<string, mixed> */
    public function moderatePost(int $post_id, string $action, string $idempotency_key): array
    {
        if (!in_array($action, ['approve', 'unapprove'], true)) {
            throw new ToolCallException('Unsupported post moderation action.');
        }

        $post = $this->access->post($post_id);
        $fid = (int) $post['fid'];
        $tid = (int) $post['tid'];
        if (!is_moderator($fid, 'canapproveunapproveposts')) {
            throw new ToolCallException('This account does not have moderator permission for that action.');
        }

        $fingerprint = IdempotencyStore::fingerprint(['post_id' => $post_id, 'action' => $action]);

        return $this->perform('moderate_post', $idempotency_key, $fingerprint, function () use ($post_id, $fid, $tid, $action): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/class_moderation.php';
            $moderation = new \Moderation();
            $ok = $action === 'approve'
                ? $moderation->approve_posts([$post_id])
                : $moderation->unapprove_posts([$post_id]);
            if (!$ok) {
                throw new ToolCallException('The post moderation action could not be completed.');
            }
            log_moderator_action(['fid' => $fid, 'tid' => $tid, 'pid' => $post_id], 'MCP post moderation: '.$action);

            return [
                'post_id' => $post_id,
                'thread_id' => $tid,
                'action' => $action,
                'applied' => true,
                'url' => Formats::url(get_post_link($post_id, $tid)),
            ];
        });
    }

    private function consumeWriteLimit(): void
    {
        if (!$this->rateLimiter->consume('write:'.$this->context->userId, Settings::writeLimit())) {
            throw new ToolCallException('The write rate limit has been exceeded.');
        }
    }

    /** @param callable(): array<string, mixed> $operation
     *  @return array<string, mixed>
     */
    private function perform(string $tool, string $key, string $fingerprint, callable $operation): array
    {
        try {
            $outcome = $this->idempotency->executeWithStatus($this->context->userId, $tool, $key, $operation, $fingerprint);
            if (!$outcome['replayed']) {
                $this->audit->log($this->context, $tool, 'success', array_intersect_key($outcome['result'], array_flip(['thread_id', 'post_id', 'action'])));
            }

            return $outcome['result'];
        } catch (\Throwable $exception) {
            $this->audit->log($this->context, $tool, 'error', ['error' => mb_substr($exception->getMessage(), 0, 200)]);
            throw $exception;
        }
    }
}
