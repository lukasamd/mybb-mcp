<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Support;

final class MybbTestState
{
    public static string $ip = '203.0.113.10';
    public static bool $bannedIp = false;
    /** @var array<int, array<string, int>> */
    public static array $forumPermissions = [];
    /** @var array<string, bool> */
    public static array $moderatorPermissions = [];
    /** @var array<int, array<string, mixed>> */
    public static array $usergroups = [];
    /** @var array<string, mixed>|false */
    public static array|false $displayGroup = ['usertitle' => 'Member'];
    /** @var list<array<string, mixed>> */
    public static array $capturedPosts = [];
    /** @var list<array<string, mixed>> */
    public static array $capturedEdits = [];
    /** @var list<array<string, mixed>> */
    public static array $capturedPms = [];
    /** @var list<array{action: string, ids: list<int>}> */
    public static array $moderationCalls = [];
    /** @var list<array{tid: int, notification: int, uid: int}> */
    public static array $subscriptions = [];
    /** @var list<array{tid: int, uid: int}> */
    public static array $unsubscriptions = [];
    /** @var list<string> */
    public static array $taskLogs = [];
    public static int $nextTid = 500;
    public static int $nextPid = 900;
    public static int $maxSubjectLength = 85;

    public static function reset(): void
    {
        self::$ip = '203.0.113.10';
        self::$bannedIp = false;
        self::$forumPermissions = [];
        self::$moderatorPermissions = [];
        self::$usergroups = [];
        self::$displayGroup = ['usertitle' => 'Member'];
        self::$capturedPosts = [];
        self::$capturedEdits = [];
        self::$capturedPms = [];
        self::$moderationCalls = [];
        self::$subscriptions = [];
        self::$unsubscriptions = [];
        self::$taskLogs = [];
        self::$nextTid = 500;
        self::$nextPid = 900;
        self::$maxSubjectLength = 85;
    }
}
