<?php

declare(strict_types=1);

use MybbMcp\Tests\Support\MybbTestState;

if (!defined('IN_MYBB')) {
    define('IN_MYBB', 1);
}
if (!defined('TABLE_PREFIX')) {
    define('TABLE_PREFIX', 'mybb_');
}
if (!defined('TIME_NOW')) {
    define('TIME_NOW', time());
}
if (!defined('MYBB_ROOT')) {
    define('MYBB_ROOT', dirname(__DIR__).'/fixtures/mybb-root/');
}

if (!class_exists('session')) {
    class session
    {
        public string $ipaddress = '';
        public string $packedip = '';
        public int $uid = 0;
    }
}

if (!class_exists('PostDataHandler')) {
    class PostDataHandler
    {
        public string $action = '';
        /** @var array<string, mixed> */
        private array $data = [];
        /** @var list<string> */
        private array $errors = [];

        public function __construct(private readonly string $method = 'insert')
        {
        }

        /** @param array<string, mixed> $data */
        public function set_data(array $data): void
        {
            $this->data = $data;
        }

        public function validate_thread(): bool
        {
            return $this->validateSubjectAndMessage();
        }

        public function validate_post(): bool
        {
            return $this->validateSubjectAndMessage();
        }

        /** @return list<string> */
        public function get_friendly_errors(): array
        {
            return $this->errors;
        }

        /** @return array{tid: int, pid: int, visible: int} */
        public function insert_thread(): array
        {
            $tid = MybbTestState::$nextTid++;
            $pid = MybbTestState::$nextPid++;
            MybbTestState::$capturedPosts[] = $this->data + ['_action' => 'thread', 'tid' => $tid, 'pid' => $pid];

            return ['tid' => $tid, 'pid' => $pid, 'visible' => 1];
        }

        /** @return array{pid: int, visible: int} */
        public function insert_post(): array
        {
            $pid = MybbTestState::$nextPid++;
            MybbTestState::$capturedPosts[] = $this->data + ['_action' => 'post', 'pid' => $pid];

            return ['pid' => $pid, 'visible' => 1];
        }

        /** @return array{visible: int} */
        public function update_post(): array
        {
            MybbTestState::$capturedEdits[] = $this->data + ['_method' => $this->method];

            return ['visible' => 1];
        }

        private function validateSubjectAndMessage(): bool
        {
            $this->errors = [];
            $subject = (string) ($this->data['subject'] ?? '');
            if (mb_strlen($subject) > MybbTestState::$maxSubjectLength) {
                $this->errors[] = 'The subject is too long.';
            }
            if (trim((string) ($this->data['message'] ?? '')) === '') {
                $this->errors[] = 'The message is empty.';
            }

            return $this->errors === [];
        }
    }
}

if (!class_exists('PMDataHandler')) {
    class PMDataHandler
    {
        /** @var array<string, mixed> */
        private array $data = [];

        /** @param array<string, mixed> $data */
        public function set_data(array $data): void
        {
            $this->data = $data;
        }

        public function validate_pm(): bool
        {
            return true;
        }

        /** @return list<string> */
        public function get_friendly_errors(): array
        {
            return [];
        }

        /** @return array{pmids: list<int>} */
        public function insert_pm(): array
        {
            MybbTestState::$capturedPms[] = $this->data;

            return ['pmids' => [701]];
        }
    }
}

if (!class_exists('Moderation')) {
    class Moderation
    {
        /** @param list<int> $tids */
        public function approve_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'approve_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $tids */
        public function unapprove_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'unapprove_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $tids */
        public function close_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'close_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $tids */
        public function open_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'open_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $tids */
        public function stick_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'stick_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $tids */
        public function unstick_threads(array $tids): bool { MybbTestState::$moderationCalls[] = ['action' => 'unstick_threads', 'ids' => $tids]; return true; }
        /** @param list<int> $pids */
        public function approve_posts(array $pids): bool { MybbTestState::$moderationCalls[] = ['action' => 'approve_posts', 'ids' => $pids]; return true; }
        /** @param list<int> $pids */
        public function unapprove_posts(array $pids): bool { MybbTestState::$moderationCalls[] = ['action' => 'unapprove_posts', 'ids' => $pids]; return true; }
    }
}

if (!function_exists('get_ip')) {
    function get_ip(): string { return MybbTestState::$ip; }
}
if (!function_exists('my_inet_pton')) {
    function my_inet_pton(string $ip): string { return (string) (@inet_pton($ip) ?: ''); }
}
if (!function_exists('is_banned_ip')) {
    function is_banned_ip(string $ip, bool $update = true): bool { return MybbTestState::$bannedIp; }
}
if (!function_exists('forum_permissions')) {
    /** @return array<string, int> */
    function forum_permissions(int $fid = 0): array { return MybbTestState::$forumPermissions[$fid] ?? ['canview' => 1, 'canviewthreads' => 1, 'canpostthreads' => 1, 'canpostreplys' => 1, 'caneditposts' => 1]; }
}
if (!function_exists('is_moderator')) {
    function is_moderator(int $fid = 0, string $permission = '', int $uid = 0): bool
    {
        return MybbTestState::$moderatorPermissions[$fid.':'.$permission]
            ?? MybbTestState::$moderatorPermissions['0:'.$permission]
            ?? MybbTestState::$moderatorPermissions[$fid.':']
            ?? false;
    }
}
if (!function_exists('get_visible_where')) {
    function get_visible_where(?string $alias = null): string
    {
        $prefix = ($alias !== null && $alias !== '') ? $alias.'.' : '';

        return $prefix.'visible=1';
    }
}
if (!function_exists('get_forum_link')) {
    function get_forum_link(int $fid): string { return 'forumdisplay.php?fid='.$fid; }
}
if (!function_exists('get_thread_link')) {
    function get_thread_link(int $tid): string { return 'showthread.php?tid='.$tid; }
}
if (!function_exists('get_post_link')) {
    function get_post_link(int $pid, int $tid = 0): string { return 'showthread.php?tid='.$tid.'&pid='.$pid.'#pid'.$pid; }
}
if (!function_exists('get_profile_link')) {
    function get_profile_link(int $uid): string { return 'member.php?action=profile&uid='.$uid; }
}
if (!function_exists('format_name')) {
    function format_name(string $name, int $group, int $display): string { return '<span>'.$name.'</span>'; }
}
if (!function_exists('my_strlen')) {
    function my_strlen(string $value): int { return mb_strlen($value, 'UTF-8'); }
}
if (!function_exists('my_substr')) {
    function my_substr(string $string, int $start, ?int $length = null): string { return $length === null ? mb_substr($string, $start, null, 'UTF-8') : mb_substr($string, $start, $length, 'UTF-8'); }
}
if (!function_exists('my_strtolower')) {
    function my_strtolower(string $value): string { return mb_strtolower($value, 'UTF-8'); }
}
if (!function_exists('my_unserialize')) {
    function my_unserialize(string $value, bool $safe = true): mixed
    {
        if ($value === '') {
            return [];
        }

        return @unserialize($value, ['allowed_classes' => false]);
    }
}
if (!function_exists('usergroup_permissions')) {
    /** @return array<string, mixed> */
    function usergroup_permissions(string $groups): array
    {
        $first = (int) explode(',', $groups)[0];

        return MybbTestState::$usergroups[$first] ?? ['canview' => 1, 'cansearch' => 1, 'isbannedgroup' => 0];
    }
}
if (!function_exists('usergroup_displaygroup')) {
    /** @return array<string, mixed>|false */
    function usergroup_displaygroup(int $group): array|false { return MybbTestState::$displayGroup; }
}
if (!function_exists('add_subscribed_thread')) {
    function add_subscribed_thread(int $tid, int $notification = 0, int $uid = 0): bool
    {
        MybbTestState::$subscriptions[] = ['tid' => $tid, 'notification' => $notification, 'uid' => $uid];

        return true;
    }
}
if (!function_exists('remove_subscribed_thread')) {
    function remove_subscribed_thread(int $tid, int $uid = 0): bool
    {
        MybbTestState::$unsubscriptions[] = ['tid' => $tid, 'uid' => $uid];

        return true;
    }
}
if (!function_exists('log_moderator_action')) {
    /** @param array<string, mixed> $data */
    function log_moderator_action(array $data, string $action = ''): void {}
}
if (!function_exists('add_task_log')) {
    /** @param array<string, mixed> $task */
    function add_task_log(array $task, string $message): void { MybbTestState::$taskLogs[] = $message; }
}
