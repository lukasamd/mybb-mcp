<?php

declare(strict_types=1);

namespace MybbMcp\Mybb;

use Mcp\Exception\ToolCallException;
use MybbMcp\Support\Cursor;

final class AccountTools
{
    public function __construct(private readonly ForumAccess $access)
    {
    }

    /** @return array<string, mixed> */
    public function getCurrentUser(): array
    {
        global $mybb;

        return [
            'id' => (int) $mybb->user['uid'],
            'username' => (string) $mybb->user['username'],
            'display_name' => strip_tags(format_name((string) $mybb->user['username'], (int) $mybb->user['usergroup'], (int) $mybb->user['displaygroup'])),
            'registered_at' => Formats::date($mybb->user['regdate']),
            'last_visit_at' => Formats::date($mybb->user['lastvisit']),
            'post_count' => (int) $mybb->user['postnum'],
            'private_messages_total' => (int) $mybb->user['pms_total'],
            'private_messages_unread' => (int) $mybb->user['pms_unread'],
            'timezone' => (string) $mybb->user['timezone'],
            'language' => (string) ($mybb->user['language'] ?: $mybb->settings['bblanguage']),
            'profile_url' => Formats::url(get_profile_link((int) $mybb->user['uid'])),
        ];
    }

    /** @return array<string, mixed> */
    public function listRecentThreads(string $mode = 'new', ?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;
        /** @var \MyBB $mybb */

        if (empty($mybb->usergroup['cansearch'])) {
            throw new ToolCallException('This account is not allowed to search the board.');
        }
        if (!in_array($mode, ['new', 'today'], true)) {
            throw new ToolCallException('mode must be either new or today.');
        }
        $position = Cursor::decode($cursor);
        $before = (int) ($position['tid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);
        $cutoff = $mode === 'new' ? (int) $mybb->user['lastvisit'] : TIME_NOW - 86400;
        $ids = $this->access->searchableForumIds();
        if ($ids === []) {
            return ['items' => [], 'next_cursor' => null];
        }

        $where = 't.fid IN ('.implode(',', $ids).") AND t.closed NOT LIKE 'moved|%' AND t.tid<".$before.' AND t.lastpost>='.$cutoff.' AND '.$this->access->visibleWhere('t');
        $query = $db->simple_select('threads t', 't.*', $where, ['order_by' => 't.tid', 'order_dir' => 'DESC', 'limit' => $limit * 4]);
        $items = [];
        while ($thread = $db->fetch_array($query)) {
            try {
                $this->access->thread((int) $thread['tid']);
            } catch (ToolCallException) {
                continue;
            }
            $items[] = $this->thread($thread);
            if (count($items) === $limit) {
                break;
            }
        }
        $last = end($items);

        return ['items' => $items, 'next_cursor' => $last && count($items) === $limit ? Cursor::encode(['tid' => $last['id']]) : null];
    }

    /** @return array<string, mixed> */
    public function listSubscribedThreads(?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;

        $position = Cursor::decode($cursor);
        $before = (int) ($position['tid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);
        $uid = (int) $mybb->user['uid'];
        $query = $db->query('SELECT s.notification, t.*, tr.dateline AS thread_read, fr.dateline AS forum_read FROM '.TABLE_PREFIX.'threadsubscriptions s INNER JOIN '.TABLE_PREFIX.'threads t ON (t.tid=s.tid) LEFT JOIN '.TABLE_PREFIX.'threadsread tr ON (tr.tid=t.tid AND tr.uid='.$uid.') LEFT JOIN '.TABLE_PREFIX.'forumsread fr ON (fr.fid=t.fid AND fr.uid='.$uid.') WHERE s.uid='.$uid.' AND t.tid<'.$before.' ORDER BY t.tid DESC LIMIT 1000');
        $items = [];
        $trackingDays = (int) $mybb->settings['threadreadcut'];
        $readCutoff = $trackingDays > 0 ? TIME_NOW - $trackingDays * 86400 : (int) $mybb->user['lastvisit'];
        while ($thread = $db->fetch_array($query)) {
            try {
                $this->access->thread((int) $thread['tid']);
            } catch (ToolCallException) {
                continue;
            }
            $lastRead = max($readCutoff, (int) $thread['thread_read'], (int) $thread['forum_read']);
            $items[] = $this->thread($thread) + [
                'notification' => match ((int) $thread['notification']) { 1 => 'email', 2 => 'private_message', default => 'none' },
                'has_unread_posts' => (int) $thread['lastpost'] > $lastRead,
            ];
            if (count($items) === $limit) {
                break;
            }
        }
        $last = end($items);

        return ['items' => $items, 'next_cursor' => $last && count($items) === $limit ? Cursor::encode(['tid' => $last['id']]) : null];
    }

    /** @return array<string, mixed> */
    public function listPrivateMessageFolders(): array
    {
        global $db, $mybb;

        $this->requirePrivateMessages();
        $folders = $this->folders();
        $counts = [];
        $query = $db->simple_select('privatemessages', 'folder,COUNT(*) AS total', 'uid='.(int) $mybb->user['uid'], ['group_by' => 'folder']);
        while ($row = $db->fetch_array($query)) {
            $counts[(int) $row['folder']] = (int) $row['total'];
        }
        $items = [];
        foreach ($folders as $id => $name) {
            $folder = $id === 0 ? 1 : $id;
            $items[] = ['id' => $id, 'name' => $name, 'message_count' => $id === 1 ? (int) $mybb->user['pms_unread'] : ($counts[$folder] ?? 0), 'unread_only' => $id === 1];
        }

        return ['items' => $items];
    }

    /** @return array<string, mixed> */
    public function listPrivateMessages(int $folder_id = 0, ?string $cursor = null, int $limit = 20): array
    {
        global $db, $mybb;

        $this->requirePrivateMessages();
        if (!array_key_exists($folder_id, $this->folders())) {
            throw new ToolCallException('The private-message folder does not exist.');
        }
        $position = Cursor::decode($cursor);
        $before = (int) ($position['pmid'] ?? PHP_INT_MAX);
        $limit = Formats::limit($limit);
        $dbFolder = $folder_id === 1 ? 1 : ($folder_id === 0 ? 1 : $folder_id);
        $where = 'pm.uid='.(int) $mybb->user['uid'].' AND pm.folder='.$dbFolder.' AND pm.pmid<'.$before;
        if ($folder_id === 1) {
            $where .= ' AND pm.status=0';
        }
        $query = $db->query('SELECT pm.*, fu.username AS fromusername, tu.username AS tousername FROM '.TABLE_PREFIX.'privatemessages pm LEFT JOIN '.TABLE_PREFIX.'users fu ON (fu.uid=pm.fromid) LEFT JOIN '.TABLE_PREFIX.'users tu ON (tu.uid=pm.toid) WHERE '.$where.' ORDER BY pm.pmid DESC LIMIT '.$limit);
        $items = [];
        while ($pm = $db->fetch_array($query)) {
            $items[] = $this->privateMessage($pm, false);
        }
        $last = end($items);

        return ['items' => $items, 'next_cursor' => $last && count($items) === $limit ? Cursor::encode(['pmid' => $last['id']]) : null];
    }

    /** @return array<string, mixed> */
    public function getPrivateMessage(int $message_id): array
    {
        global $db, $mybb;

        $this->requirePrivateMessages();
        $query = $db->query('SELECT pm.*, fu.username AS fromusername, tu.username AS tousername FROM '.TABLE_PREFIX.'privatemessages pm LEFT JOIN '.TABLE_PREFIX.'users fu ON (fu.uid=pm.fromid) LEFT JOIN '.TABLE_PREFIX.'users tu ON (tu.uid=pm.toid) WHERE pm.pmid='.(int) $message_id.' AND pm.uid='.(int) $mybb->user['uid'].' LIMIT 1');
        $pm = $db->fetch_array($query);
        if (!is_array($pm) || (int) ($pm['pmid'] ?? 0) !== $message_id) {
            throw new ToolCallException('The private message does not exist or is not accessible.');
        }

        return $this->privateMessage($pm, true);
    }

    public function requirePrivateMessages(): void
    {
        global $mybb;

        if ((int) $mybb->settings['enablepms'] !== 1 || empty($mybb->user['uid']) || empty($mybb->usergroup['canusepms'])) {
            throw new ToolCallException('Private messaging is not available for this account.');
        }
    }

    /** @return array<int, string> */
    private function folders(): array
    {
        global $mybb;

        $folders = [0 => 'Inbox', 1 => 'Unread', 2 => 'Sent Items', 3 => 'Drafts', 4 => 'Trash Can'];
        foreach (explode('$%%$', (string) $mybb->user['pmfolders']) as $value) {
            $parts = explode('**', $value, 2);
            if (count($parts) === 2 && (int) $parts[0] >= 5) {
                $folders[(int) $parts[0]] = (string) $parts[1];
            }
        }

        return $folders;
    }

    /** @param array<string, mixed> $thread
     *  @return array<string, mixed>
     */
    private function thread(array $thread): array
    {
        return ['id' => (int) $thread['tid'], 'forum_id' => (int) $thread['fid'], 'subject' => (string) $thread['subject'], 'author_id' => (int) $thread['uid'], 'author' => (string) $thread['username'], 'last_post_at' => Formats::date($thread['lastpost']), 'reply_count' => (int) $thread['replies'], 'url' => Formats::url(get_thread_link((int) $thread['tid']))];
    }

    /** @param array<string, mixed> $pm
     *  @return array<string, mixed>
     */
    private function privateMessage(array $pm, bool $body): array
    {
        $result = [
            'id' => (int) $pm['pmid'],
            'folder_id' => (int) $pm['folder'],
            'subject' => (string) $pm['subject'],
            'from_user_id' => (int) $pm['fromid'],
            'from_username' => (string) $pm['fromusername'],
            'to_user_id' => (int) $pm['toid'],
            'to_username' => (string) $pm['tousername'],
            'sent_at' => Formats::date($pm['dateline']),
            'is_unread' => (int) $pm['status'] === 0 && (int) $pm['folder'] === 1,
        ];
        if ($body) {
            $result['message_mycode'] = (string) $pm['message'];
            $recipients = my_unserialize((string) $pm['recipients'], false);
            $result['recipient_ids'] = is_array($recipients) ? array_values(array_map('intval', $recipients['to'] ?? [])) : [];
            if ((int) $pm['fromid'] === (int) ($GLOBALS['mybb']->user['uid'] ?? 0)) {
                $result['bcc_recipient_ids'] = is_array($recipients) ? array_values(array_map('intval', $recipients['bcc'] ?? [])) : [];
            }
        }

        return $result;
    }
}
