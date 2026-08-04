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
    public function createThread(int $forum_id, string $subject, string $message_mycode, string $idempotency_key): array
    {
        global $mybb, $session;

        $forum = $this->access->forum($forum_id, false);
        $permissions = forum_permissions($forum_id);
        $this->postingPreflight();
        if ((string) $forum['type'] !== 'f' || empty($forum['open']) || (string) $forum['linkto'] !== '' || empty($permissions['canpostthreads'])) {
            throw new ToolCallException('This account cannot create a thread in that forum.');
        }
        $this->consumeWriteLimit();

        return $this->perform('create_thread', $idempotency_key, function () use ($forum_id, $subject, $message_mycode, $mybb, $session): array {
            require_once MYBB_ROOT.'inc/datahandlers/post.php';
            $handler = new \PostDataHandler('insert');
            $handler->action = 'thread';
            $handler->set_data([
                'fid' => $forum_id,
                'prefix' => 0,
                'subject' => $subject,
                'icon' => 0,
                'uid' => (int) $mybb->user['uid'],
                'username' => (string) $mybb->user['username'],
                'message' => $message_mycode,
                'ipaddress' => $session->packedip,
                'posthash' => '',
                'savedraft' => 0,
                'options' => ['signature' => 0, 'subscriptionmethod' => 0, 'disablesmilies' => 0],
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
        $this->consumeWriteLimit();

        return $this->perform('create_post', $idempotency_key, function () use ($thread, $message_mycode, $reply_to_post_id, $subscription, $mybb, $session): array {
            require_once MYBB_ROOT.'inc/datahandlers/post.php';
            $handler = new \PostDataHandler('insert');
            $handler->action = 'post';
            $handler->set_data([
                'tid' => (int) $thread['tid'],
                'replyto' => $reply_to_post_id ?? 0,
                'fid' => (int) $thread['fid'],
                'subject' => 'RE: '.(string) $thread['subject'],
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
        $this->consumeWriteLimit();

        return $this->perform('send_private_message', $idempotency_key, function () use ($to, $bcc, $subject, $message_mycode, $mybb, $session): array {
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
    private function perform(string $tool, string $key, callable $operation): array
    {
        try {
            $result = $this->idempotency->execute($this->context->userId, $tool, $key, $operation);
            $this->audit->log($this->context, $tool, 'success', array_intersect_key($result, array_flip(['thread_id', 'post_id'])));
            return $result;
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
