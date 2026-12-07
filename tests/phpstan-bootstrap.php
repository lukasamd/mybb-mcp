<?php

declare(strict_types=1);

define('MYBB_ROOT', __DIR__.'/fixtures/mybb-root/');
define('TABLE_PREFIX', 'mybb_');
define('TIME_NOW', time());

class MyBB { public mixed $user; public mixed $usergroup; public mixed $settings; public mixed $post_code; public string $request_method = 'get'; public function get_input(string $name): mixed { return null; } }
class session { public string $ipaddress; public string $packedip; public int $uid; }
class PostDataHandler { public string $action; public function __construct(string $method = '') {} public function set_data(array $data): void {} public function validate_thread(): bool { return true; } public function validate_post(): bool { return true; } public function get_friendly_errors(): array { return []; } public function insert_thread(): array { return []; } public function insert_post(): array { return []; } public function update_post(): array { return []; } }
class PMDataHandler { public function set_data(array $data): void {} public function validate_pm(): bool { return true; } public function get_friendly_errors(): array { return []; } public function insert_pm(): array { return []; } }
class Moderation { /** @param list<int> $tids */ public function approve_threads(array $tids): bool { return true; } /** @param list<int> $tids */ public function unapprove_threads(array $tids): bool { return true; } /** @param list<int> $tids */ public function close_threads(array $tids): bool { return true; } /** @param list<int> $tids */ public function open_threads(array $tids): bool { return true; } /** @param list<int> $tids */ public function stick_threads(array $tids): bool { return true; } /** @param list<int> $tids */ public function unstick_threads(array $tids): bool { return true; } /** @param list<int> $pids */ public function approve_posts(array $pids): bool { return true; } /** @param list<int> $pids */ public function unapprove_posts(array $pids): bool { return true; } }
class Table { public function construct_header(string $data, array $extra = []): void {} public function construct_cell(string $data, array $extra = []): void {} public function construct_row(array $extra = []): void {} public function output(string $heading): void {} }

function get_ip(): string { return ''; }
function format_name(string $name, int $group, int $display): string { return $name; }
function get_profile_link(int $uid): string { return ''; }
function get_thread_link(int $tid): string { return ''; }
function get_forum_link(int $fid): string { return ''; }
function get_post_link(int $pid, int $tid = 0): string { return ''; }
function forum_permissions(int $fid = 0): array { return []; }
function is_moderator(int $fid = 0, string $permission = '', int $uid = 0): bool { return false; }
function get_visible_where(?string $alias = null): string { return 'visible=1'; }
function my_unserialize(string $value, bool $safe = true): mixed { return []; }
function my_strtolower(string $value): string { return strtolower($value); }
function my_inet_pton(string $value): string { return ''; }
function is_banned_ip(string $ip, bool $update = true): bool { return false; }
function usergroup_permissions(string $groups): array { return []; }
/** @return array<string, mixed>|false */
function usergroup_displaygroup(int $group): array|false { return []; }
function verify_post_check(string $key): void {}
function error_no_permission(): never { throw new RuntimeException(); }
function redirect(string $url, string $message = ''): never { throw new RuntimeException(); }
function htmlspecialchars_uni(string $value): string { return $value; }
function add_breadcrumb(string $name, string $url = ''): void {}
function output_page(string $page): void {}
function my_date(string $format, int $timestamp): string { return ''; }
function my_strlen(string $value): int { return strlen($value); }
function my_substr(string $string, int $start, ?int $length = null): string { return $length === null ? substr($string, $start) : substr($string, $start, $length); }
function add_subscribed_thread(int $tid, int $notification = 0, int $uid = 0): bool { return true; }
function remove_subscribed_thread(int $tid, int $uid = 0): bool { return true; }
/** @param array<string, mixed> $data */
function log_moderator_action(array $data, string $action = ''): void {}
function flash_message(string $message, string $type = ''): void {}
function admin_redirect(string $url): never { throw new RuntimeException(); }
function multipage(int $count, int $perpage, int $page, string $url): string { return ''; }
function rebuild_settings(): void {}
/** @param array<string, mixed> $task */
function fetch_next_run(array $task): int { return 0; }
/** @param array<string, mixed> $task */
function add_task_log(array $task, string $message): void {}
