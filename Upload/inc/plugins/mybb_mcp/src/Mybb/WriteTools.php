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
use MybbMcp\Support\Clock;

final class WriteTools
{
    private readonly IdempotencyStore $idempotency;
    private readonly AuditLogger $audit;
    private readonly RateLimiter $rateLimiter;

    public function __construct(
        private readonly UserContext $context,
        private readonly ForumAccess $access,
        private readonly AccountTools $accounts,
        MybbDatabase $database,
    ) {
        $this->idempotency = new IdempotencyStore($database);
        $this->audit = new AuditLogger($database);
        $this->rateLimiter = new RateLimiter($database);
    }

    /** @return array<string, mixed> */
    public function createThread(
        int $forum_id,
        string $subject,
        string $message_mycode,
        string $idempotency_key,
        ?int $prefix_id = null,
        string $subscription = 'none',
    ): array {
        global $mybb, $session;

        $forum = $this->access->forum($forum_id, false);
        $permissions = forum_permissions($forum_id);
        $this->postingPreflight();
        if ((string) $forum['type'] !== 'f' || empty($forum['open']) || (string) $forum['linkto'] !== '' || empty($permissions['canpostthreads'])) {
            throw new ToolCallException('This account cannot create a thread in that forum.');
        }

        $prefix = 0;
        if ($prefix_id !== null) {
            $allowedPrefixIds = array_column($this->access->availablePrefixes($forum_id), 'id');
            if (!in_array($prefix_id, $allowedPrefixIds, true)) {
                throw new ToolCallException('The requested thread prefix is not available in this forum.');
            }
            $prefix = $prefix_id;
        }
        $subscriptionMethod = match ($subscription) {
            'none' => '',
            'no_notification' => 'none',
            'email' => 'email',
            'pm' => 'pm',
            default => throw new ToolCallException('subscription must be one of none, no_notification, email, or pm.'),
        };

        $fingerprint = IdempotencyStore::fingerprint([
            'forum_id' => $forum_id,
            'subject' => $subject,
            'message_mycode' => $message_mycode,
            'prefix_id' => $prefix,
            'subscription' => $subscription,
        ]);

        return $this->perform('create_thread', $idempotency_key, $fingerprint, function () use ($forum_id, $subject, $message_mycode, $prefix, $subscriptionMethod, $mybb, $session): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/datahandlers/post.php';
            $handler = new \PostDataHandler('insert');
            $handler->action = 'thread';
            $handler->set_data([
                'fid' => $forum_id,
                'prefix' => $prefix,
                'subject' => $subject,
                'icon' => 0,
                'uid' => (int) $mybb->user['uid'],
                'username' => (string) $mybb->user['username'],
                'message' => $message_mycode,
                'ipaddress' => $session->packedip,
                'posthash' => '',
                'savedraft' => 0,
                'options' => ['signature' => 0, 'subscriptionmethod' => $subscriptionMethod, 'disablesmilies' => 0],
            ]);
            if (!$handler->validate_thread()) {
                throw new ToolCallException(implode(' ', $handler->get_friendly_errors()));
            }
            $result = $handler->insert_thread();

            return [
                'thread_id' => (int) $result['tid'],
                'post_id' => (int) $result['pid'],
                'visible' => (int) $result['visible'] === 1,
                'url' => Formats::url(get_thread_link((int) $result['tid'])),
            ];
        });
    }

    /** @return array<string, mixed> */
    public function createPost(int $thread_id, string $message_mycode, string $idempotency_key, ?int $reply_to_post_id = null): array
    {
        global $db, $mybb, $session;

        $thread = $this->access->thread($thread_id);
        $fid = (int) $thread['fid'];
        $forum = $this->access->forum($fid, false);
        $permissions = forum_permissions($fid);
        $this->postingPreflight();
        if (empty($forum['open']) || (string) $forum['type'] !== 'f' || empty($permissions['canpostreplys'])) {
            throw new ToolCallException('This account cannot reply in that forum.');
        }
        if ((!empty($permissions['canonlyreplyownthreads']) || !empty($permissions['canonlyviewownthreads'])) && (int) $thread['uid'] !== $this->context->userId && !is_moderator($fid)) {
            throw new ToolCallException('This account can only reply to its own threads in that forum.');
        }
        if ((int) $thread['closed'] === 1 && !is_moderator($fid, 'canpostclosedthreads')) {
            throw new ToolCallException('The thread is closed.');
        }
        if ($reply_to_post_id !== null) {
            $reply = $this->access->post($reply_to_post_id);
            if ((int) $reply['tid'] !== $thread_id) {
                throw new ToolCallException('reply_to_post_id does not belong to the target thread.');
            }
        }
        $subscription = '';
        $query = $db->simple_select('threadsubscriptions', 'notification', 'uid='.$this->context->userId.' AND tid='.$thread_id, ['limit' => 1]);
        $notification = $db->fetch_field($query, 'notification');
        if ($notification !== false && $notification !== null) {
            $subscription = match ((int) $notification) { 1 => 'email', 2 => 'pm', default => 'none' };
        }

        $baseSubject = (string) $thread['subject'];
        $replySubject = str_starts_with(strtoupper($baseSubject), 'RE: ') ? $baseSubject : 'RE: '.$baseSubject;
        $replySubject = my_substr($replySubject, 0, 85);

        $fingerprint = IdempotencyStore::fingerprint([
            'thread_id' => $thread_id,
            'message_mycode' => $message_mycode,
            'reply_to_post_id' => $reply_to_post_id,
        ]);

        return $this->perform('create_post', $idempotency_key, $fingerprint, function () use ($thread, $replySubject, $message_mycode, $reply_to_post_id, $subscription, $mybb, $session): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/datahandlers/post.php';
            $handler = new \PostDataHandler('insert');
            $handler->action = 'post';
            $handler->set_data([
                'tid' => (int) $thread['tid'],
                'replyto' => $reply_to_post_id ?? 0,
                'fid' => (int) $thread['fid'],
                'subject' => $replySubject,
                'icon' => 0,
                'uid' => (int) $mybb->user['uid'],
                'username' => (string) $mybb->user['username'],
                'message' => $message_mycode,
                'ipaddress' => $session->packedip,
                'posthash' => '',
                'savedraft' => 0,
                'options' => ['signature' => 0, 'subscriptionmethod' => $subscription, 'disablesmilies' => 0],
            ]);
            if (!$handler->validate_post()) {
                throw new ToolCallException(implode(' ', $handler->get_friendly_errors()));
            }
            $result = $handler->insert_post();

            return [
                'post_id' => (int) $result['pid'],
                'thread_id' => (int) $thread['tid'],
                'visible' => (int) $result['visible'] === 1,
                'url' => Formats::url(get_post_link((int) $result['pid'], (int) $thread['tid'])),
            ];
        });
    }

    /** @return array<string, mixed> */
    public function editPost(
        int $post_id,
        string $message_mycode,
        string $idempotency_key,
        ?string $subject = null,
        ?string $edit_reason = null,
    ): array {
        global $mybb;

        $this->postingPreflight();
        $post = $this->access->post($post_id);
        $thread = $this->access->thread((int) $post['tid']);
        $fid = (int) $post['fid'];
        $forum = $this->access->forum($fid, false);
        $permissions = forum_permissions($fid);
        $isMod = is_moderator($fid, 'caneditposts');

        if (!$isMod) {
            if ((int) $post['uid'] !== $this->context->userId || empty($permissions['caneditposts'])) {
                throw new ToolCallException('This account cannot edit that post.');
            }
            if (empty($forum['open']) || (int) $thread['closed'] === 1) {
                throw new ToolCallException('Cannot edit posts in a closed forum or thread.');
            }
            $editTimeLimit = (int) ($mybb->settings['edittimelimit'] ?? 0);
            if ($editTimeLimit > 0 && (int) $post['dateline'] < (Clock::now() - ($editTimeLimit * 60))) {
                throw new ToolCallException('The edit time limit for this post has expired.');
            }
        }

        $targetSubject = $subject !== null ? trim($subject) : (string) $post['subject'];
        $targetReason = $edit_reason !== null ? trim($edit_reason) : '';
        $fingerprint = IdempotencyStore::fingerprint([
            'post_id' => $post_id,
            'message_mycode' => $message_mycode,
            'subject' => $targetSubject,
            'edit_reason' => $targetReason,
        ]);

        return $this->perform('edit_post', $idempotency_key, $fingerprint, function () use ($post, $thread, $targetSubject, $message_mycode, $targetReason, $mybb): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/datahandlers/post.php';
            $handler = new \PostDataHandler('update');
            $handler->action = 'post';
            $handler->set_data([
                'pid' => (int) $post['pid'],
                'tid' => (int) $thread['tid'],
                'fid' => (int) $post['fid'],
                'subject' => $targetSubject,
                'message' => $message_mycode,
                'edit_uid' => (int) $mybb->user['uid'],
                'editreason' => $targetReason,
                'options' => [
                    'signature' => (int) ($post['includesig'] ?? 0),
                    'disablesmilies' => (int) ($post['smilieoff'] ?? 0),
                ],
            ]);
            if (!$handler->validate_post()) {
                throw new ToolCallException(implode(' ', $handler->get_friendly_errors()));
            }
            $result = $handler->update_post();

            return [
                'post_id' => (int) $post['pid'],
                'thread_id' => (int) $thread['tid'],
                'visible' => (int) ($result['visible'] ?? $post['visible'] ?? 1) === 1,
                'url' => Formats::url(get_post_link((int) $post['pid'], (int) $thread['tid'])),
            ];
        });
    }

    /** @return array<string, mixed> */
    public function subscribeThread(int $thread_id, string $idempotency_key, string $notification = 'none'): array
    {
        $thread = $this->access->thread($thread_id);
        $notificationValue = match ($notification) {
            'none' => 0,
            'email' => 1,
            'private_message' => 2,
            default => throw new ToolCallException('notification must be one of none, email, or private_message.'),
        };
        $fingerprint = IdempotencyStore::fingerprint([
            'thread_id' => $thread_id,
            'notification' => $notification,
        ]);

        return $this->perform('subscribe_thread', $idempotency_key, $fingerprint, function () use ($thread, $notification, $notificationValue): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/functions_user.php';
            add_subscribed_thread((int) $thread['tid'], $notificationValue, $this->context->userId);

            return [
                'thread_id' => (int) $thread['tid'],
                'subscribed' => true,
                'notification' => $notification,
                'url' => Formats::url(get_thread_link((int) $thread['tid'])),
            ];
        });
    }

    /** @return array<string, mixed> */
    public function unsubscribeThread(int $thread_id, string $idempotency_key): array
    {
        $fingerprint = IdempotencyStore::fingerprint(['thread_id' => $thread_id]);

        return $this->perform('unsubscribe_thread', $idempotency_key, $fingerprint, function () use ($thread_id): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/functions_user.php';
            remove_subscribed_thread($thread_id, $this->context->userId);

            return [
                'thread_id' => $thread_id,
                'subscribed' => false,
            ];
        });
    }

    /** @param list<string> $to_usernames
     *  @param list<string> $bcc_usernames
     *  @return array<string, mixed>
     */
    public function sendPrivateMessage(array $to_usernames, string $subject, string $message_mycode, string $idempotency_key, array $bcc_usernames = []): array
    {
        global $mybb, $session;
        /** @var \MyBB $mybb */

        $this->accounts->requirePrivateMessages();
        if (empty($mybb->usergroup['cansendpms'])) {
            throw new ToolCallException('This account is not allowed to send private messages.');
        }
        $to = $this->usernames($to_usernames);
        $bcc = $this->usernames($bcc_usernames);
        if ($to === []) {
            throw new ToolCallException('At least one recipient is required.');
        }

        $fingerprint = IdempotencyStore::fingerprint([
            'to' => $to,
            'bcc' => $bcc,
            'subject' => $subject,
            'message_mycode' => $message_mycode,
        ]);

        return $this->perform('send_private_message', $idempotency_key, $fingerprint, function () use ($to, $bcc, $subject, $message_mycode, $mybb, $session): array {
            $this->consumeWriteLimit();
            require_once MYBB_ROOT.'inc/datahandlers/pm.php';
            $handler = new \PMDataHandler();
            $data = [
                'subject' => $subject,
                'message' => $message_mycode,
                'icon' => 0,
                'fromid' => (int) $mybb->user['uid'],
                'to' => $to,
                'do' => '',
                'pmid' => 0,
                'ipaddress' => $session->packedip,
                'options' => ['signature' => 0, 'disablesmilies' => 0, 'savecopy' => 1, 'readreceipt' => 0],
            ];
            if ($bcc !== []) {
                $data['bcc'] = $bcc;
            }
            $handler->set_data($data);
            if (!$handler->validate_pm()) {
                throw new ToolCallException(implode(' ', $handler->get_friendly_errors()));
            }
            $result = $handler->insert_pm();

            return ['sent' => true, 'recipient_message_ids' => array_values(array_map('intval', $result['pmids'] ?? []))];
        });
    }

    private function postingPreflight(): void
    {
        global $mybb;

        if ($this->context->userId <= 0 || !empty($mybb->user['suspendposting'])) {
            throw new ToolCallException('Posting is not available for this account.');
        }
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
                $this->audit->log($this->context, $tool, 'success', array_intersect_key($outcome['result'], array_flip(['thread_id', 'post_id'])));
            }

            return $outcome['result'];
        } catch (\Throwable $exception) {
            $this->audit->log($this->context, $tool, 'error', ['error' => mb_substr($exception->getMessage(), 0, 200)]);
            throw $exception;
        }
    }

    /** @param list<string> $values
     *  @return list<string>
     */
    private function usernames(array $values): array
    {
        $result = [];
        foreach ($values as $value) {
            if (is_string($value) && trim($value) !== '') {
                $result[my_strtolower(trim($value))] = trim($value);
            }
        }

        return array_values($result);
    }
}
