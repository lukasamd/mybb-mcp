<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use Mcp\Exception\ToolCallException;
use MybbMcp\Auth\UserContext;
use MybbMcp\Config\Scopes;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Database\SchemaInstaller;
use MybbMcp\Mcp\ServerFactory;
use MybbMcp\Mybb\AccountTools;
use MybbMcp\Mybb\Formats;
use MybbMcp\Mybb\ForumAccess;
use MybbMcp\Mybb\ForumTools;
use MybbMcp\Mybb\ModerationTools;
use MybbMcp\Mybb\WriteTools;
use MybbMcp\Tests\Support\MybbTestState;
use MybbMcp\Tests\Support\SqliteMybbDriver;
use PHPUnit\Framework\TestCase;

require_once dirname(__DIR__).'/Support/MybbRuntimeStubs.php';

final class MybbToolsTest extends TestCase
{
    private SqliteMybbDriver $driver;
    private MybbDatabase $database;

    protected function setUp(): void
    {
        MybbTestState::reset();
        $this->driver = new SqliteMybbDriver();
        $this->database = new MybbDatabase($this->driver);
        $GLOBALS['db'] = $this->driver;
        (new SchemaInstaller($this->database))->install();
        $this->createMybbTables();
        $this->seedMybbData();
    }

    public function testFormatsStripMyCodeAndLikeOperator(): void
    {
        $mycode = "[b]Hello[/b] [url=https://example.com]Click[/url]\n[quote='Alice']Quoted[/quote]";
        $plain = Formats::stripMyCode($mycode);
        self::assertStringContainsString('Hello Click (https://example.com)', $plain);
        self::assertStringContainsString('> Quoted', $plain);
        self::assertStringNotContainsString('[b]', $plain);

        self::assertSame('ILIKE', Formats::likeOperator((object) ['type' => 'pgsql']));
        self::assertSame('LIKE', Formats::likeOperator((object) ['type' => 'mysqli']));
        self::assertSame(1700000000, Formats::parseTimestamp('1700000000'));
        self::assertGreaterThan(0, Formats::parseTimestamp('2025-01-01T00:00:00Z'));
    }

    public function testForumToolsOrderingExactPaginationEnrichedFieldsAndNewReadTools(): void
    {
        $access = new ForumAccess();
        $tools = new ForumTools($access, $this->database, false);

        // Forums ordered by disporder (forum 2 has disporder 1, forum 1 has disporder 2; password forum 3 excluded).
        $forums = $tools->listForums(null, 2);
        self::assertCount(2, $forums['items']);
        self::assertSame(2, $forums['items'][0]['id']);
        self::assertSame(1, $forums['items'][1]['id']);
        // Exact pagination: only 2 accessible forums exist, so next_cursor MUST be null!
        self::assertNull($forums['next_cursor']);
        self::assertTrue($forums['items'][0]['can_post_threads']);

        // Thread summary includes sticky, closed, prefix, first_post_id, has_poll.
        $threads = $tools->listThreads(1);
        self::assertCount(2, $threads['items']);
        self::assertSame('Solved', $threads['items'][0]['prefix']);
        self::assertTrue($threads['items'][0]['sticky']);
        self::assertNull($threads['next_cursor']);

        // Reverse/tail list_posts + since + plain_text.
        $postsDesc = $tools->listPosts(10, null, 1, 'desc', null, 'plain_text');
        self::assertCount(1, $postsDesc['items']);
        self::assertSame(102, $postsDesc['items'][0]['id']);
        self::assertSame('Second bold post', $postsDesc['items'][0]['message_text']);
        self::assertNotNull($postsDesc['next_cursor']);

        $page2 = $tools->listPosts(10, $postsDesc['next_cursor'], 1, 'desc', null, 'plain_text');
        self::assertCount(1, $page2['items']);
        self::assertSame(101, $page2['items'][0]['id']);
        self::assertNull($page2['next_cursor']);

        // Announcements, board stats, prefixes, users, user threads/posts.
        $announcements = $tools->listAnnouncements(null, null, 20, 'plain_text');
        self::assertCount(1, $announcements['items']);
        self::assertTrue($announcements['items'][0]['is_global']);
        self::assertSame('Welcome!', $announcements['items'][0]['message_text']);

        $stats = $tools->getBoardStats();
        self::assertSame('Test Forum', $stats['board_name']);
        self::assertSame(12, $stats['total_threads']);

        $prefixes = $tools->listThreadPrefixes(1);
        self::assertCount(1, $prefixes['items']);
        self::assertSame('Solved', $prefixes['items'][0]['prefix']);

        $user = $tools->getUser(42);
        self::assertSame('alice', $user['username']);
        self::assertArrayNotHasKey('email', $user);

        $foundUsers = $tools->searchUsers('ali');
        self::assertCount(1, $foundUsers['items']);
        self::assertNull($foundUsers['next_cursor']);

        $userThreads = $tools->listUserThreads(42);
        self::assertCount(2, $userThreads['items']);

        $userPosts = $tools->listUserPosts(42, null, 20, 'plain_text');
        self::assertCount(2, $userPosts['items']);
    }

    public function testGuestBodySearchIsBlockedByDefault(): void
    {
        $tools = new ForumTools(new ForumAccess(), $this->database, true);

        $this->expectException(ToolCallException::class);
        $this->expectExceptionMessage('public endpoint');
        $tools->searchThreads('hello', 'titles_and_posts');
    }

    public function testAccountToolsRecentSubscribedOrderingAndPmFolderConsistency(): void
    {
        $account = new AccountTools(new ForumAccess());

        // Thread 10 has newer lastpost than thread 11 even though tid 10 < 11!
        $recent = $account->listRecentThreads('today');
        self::assertCount(2, $recent['items']);
        self::assertSame(10, $recent['items'][0]['id']);
        self::assertSame(11, $recent['items'][1]['id']);
        self::assertNull($recent['next_cursor']);

        $subscribed = $account->listSubscribedThreads();
        self::assertCount(1, $subscribed['items']);
        self::assertSame(10, $subscribed['items'][0]['id']);
        self::assertTrue($subscribed['items'][0]['has_unread_posts']);

        // PM in DB folder=1 (Inbox, read status=1) must report folder_id=0 (Inbox), NOT 1 (Unread)!
        $pms = $account->listPrivateMessages(0);
        self::assertCount(1, $pms['items']);
        self::assertSame(0, $pms['items'][0]['folder_id']);
        self::assertFalse($pms['items'][0]['is_unread']);

        $pmDetail = $account->getPrivateMessage(301, 'plain_text');
        self::assertSame('Hello PM', $pmDetail['message_text']);
        self::assertSame(0, $pmDetail['folder_id']);
    }

    public function testWriteToolsTruncatesLongReplySubjectHandlesEditsSubscriptionsAndIdempotentReplay(): void
    {
        $context = new UserContext(42, [Scopes::FORUM_WRITE, Scopes::PM_WRITE], 'client-1');
        $access = new ForumAccess();
        $account = new AccountTools($access);
        $write = new WriteTools($context, $access, $account, $this->database);

        // Thread 11 has an 85-character subject; replying must NOT fail with "subject is too long"!
        $reply = $write->createPost(11, 'Reply body', 'reply-key-123456');
        self::assertSame(11, $reply['thread_id']);
        self::assertLessThanOrEqual(85, mb_strlen((string) MybbTestState::$capturedPosts[0]['subject']));

        // Replaying with same key returns cached result without consuming write rate limit or duplicating audit.
        $GLOBALS['mybb']->settings['mybb_mcp_write_limit'] = '1';
        $replayed = $write->createPost(11, 'Reply body', 'reply-key-123456');
        self::assertSame($reply, $replayed);
        self::assertCount(1, $this->database->fetchAll($this->database->select('mcp_audit')));

        // Reset write limit for next write tests.
        $GLOBALS['mybb']->settings['mybb_mcp_write_limit'] = '20';

        // Create thread with prefix.
        $created = $write->createThread(1, 'New Thread', 'Body', 'thread-key-12345', 1, 'email');
        self::assertGreaterThan(0, $created['thread_id']);
        self::assertSame(1, MybbTestState::$capturedPosts[1]['prefix']);

        // Edit own post.
        $edited = $write->editPost(101, 'Updated body', 'edit-key-1234567', null, 'Fix typo');
        self::assertSame(101, $edited['post_id']);
        self::assertCount(1, MybbTestState::$capturedEdits);

        // Subscribe and unsubscribe.
        $sub = $write->subscribeThread(10, 'sub-key-12345678', 'email');
        self::assertTrue($sub['subscribed']);
        self::assertCount(1, MybbTestState::$subscriptions);

        $unsub = $write->unsubscribeThread(10, 'unsub-key-123456');
        self::assertFalse($unsub['subscribed']);
        self::assertCount(1, MybbTestState::$unsubscriptions);
    }

    public function testModerationToolsEnforcePermissionsAndExecuteActions(): void
    {
        $context = new UserContext(42, [Scopes::MOD_READ, Scopes::MOD_WRITE], 'client-1');
        $mod = new ModerationTools($context, new ForumAccess(), $this->database);

        MybbTestState::$moderatorPermissions['1:canviewunapprove'] = true;
        MybbTestState::$moderatorPermissions['1:canopenclosethreads'] = true;
        MybbTestState::$moderatorPermissions['1:canapproveunapproveposts'] = true;

        $unapprovedThreads = $mod->listUnapprovedThreads();
        self::assertCount(1, $unapprovedThreads['items']);
        self::assertSame(12, $unapprovedThreads['items'][0]['id']);

        $unapprovedPosts = $mod->listUnapprovedPosts();
        self::assertCount(1, $unapprovedPosts['items']);
        self::assertSame(103, $unapprovedPosts['items'][0]['id']);

        $closed = $mod->moderateThread(10, 'close', 'mod-close-123456');
        self::assertTrue($closed['applied']);
        self::assertSame('close_threads', MybbTestState::$moderationCalls[0]['action']);

        $approvedPost = $mod->moderatePost(101, 'approve', 'mod-post-1234567');
        self::assertTrue($approvedPost['applied']);
        self::assertSame('approve_posts', MybbTestState::$moderationCalls[1]['action']);
    }

    public function testServerFactoryBuildsWithToolsResourcesAndPrompts(): void
    {
        $context = new UserContext(42, [Scopes::FORUM_READ, Scopes::PROFILE_READ, Scopes::PM_READ, Scopes::FORUM_WRITE], 'client-1');
        $server = (new ServerFactory())->create($context, str_repeat('f', 64));
        self::assertInstanceOf(\Mcp\Server::class, $server);
    }

    private function createMybbTables(): void
    {
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'forums (fid integer PRIMARY KEY, pid integer, disporder integer, name text, description text, type text, active integer, open integer, linkto text, password text, unsearchable integer, threads integer, posts integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'threads (tid integer PRIMARY KEY, fid integer, prefix integer, subject text, uid integer, username text, firstpost integer, dateline integer, lastpost integer, lastposter text, replies integer, views integer, closed text, sticky integer, poll integer, visible integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'posts (pid integer PRIMARY KEY, tid integer, fid integer, replyto integer, subject text, uid integer, username text, message text, dateline integer, edittime integer, includesig integer, smilieoff integer, visible integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'announcements (aid integer PRIMARY KEY, fid integer, uid integer, subject text, message text, startdate integer, enddate integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'users (uid integer PRIMARY KEY, username text, usergroup integer, additionalgroups text, displaygroup integer, usertitle text, regdate integer, lastactive integer, postnum integer, threadnum integer, website text, avatar text)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'threadsubscriptions (sid integer PRIMARY KEY, uid integer, tid integer, notification integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'threadsread (tid integer, uid integer, dateline integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'forumsread (fid integer, uid integer, dateline integer)');
        $this->driver->write_query('CREATE TABLE '.TABLE_PREFIX.'privatemessages (pmid integer PRIMARY KEY, uid integer, toid integer, fromid integer, folder integer, subject text, message text, dateline integer, status integer, recipients text)');
    }

    private function seedMybbData(): void
    {
        $now = TIME_NOW;
        $this->driver->insert_query('forums', ['fid' => 1, 'pid' => 0, 'disporder' => 2, 'name' => 'General', 'description' => 'General talk', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => '', 'unsearchable' => 0, 'threads' => 2, 'posts' => 2]);
        $this->driver->insert_query('forums', ['fid' => 2, 'pid' => 0, 'disporder' => 1, 'name' => 'News', 'description' => 'Board news', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => '', 'unsearchable' => 0, 'threads' => 0, 'posts' => 0]);
        $this->driver->insert_query('forums', ['fid' => 3, 'pid' => 0, 'disporder' => 3, 'name' => 'Secret', 'description' => 'Protected', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => 'secret', 'unsearchable' => 0, 'threads' => 0, 'posts' => 0]);

        $this->driver->insert_query('users', ['uid' => 42, 'username' => 'alice', 'usergroup' => 2, 'additionalgroups' => '', 'displaygroup' => 2, 'usertitle' => 'Member', 'regdate' => $now - 100000, 'lastactive' => $now, 'postnum' => 10, 'threadnum' => 2, 'website' => 'https://alice.example', 'avatar' => '']);

        $this->driver->insert_query('threads', ['tid' => 10, 'fid' => 1, 'prefix' => 1, 'subject' => 'First thread', 'uid' => 42, 'username' => 'alice', 'firstpost' => 101, 'dateline' => $now - 5000, 'lastpost' => $now - 10, 'lastposter' => 'alice', 'replies' => 1, 'views' => 50, 'closed' => '', 'sticky' => 1, 'poll' => 0, 'visible' => 1]);
        $this->driver->insert_query('threads', ['tid' => 11, 'fid' => 1, 'prefix' => 0, 'subject' => str_repeat('X', 85), 'uid' => 42, 'username' => 'alice', 'firstpost' => 104, 'dateline' => $now - 2000, 'lastpost' => $now - 1000, 'lastposter' => 'alice', 'replies' => 0, 'views' => 5, 'closed' => '', 'sticky' => 0, 'poll' => 0, 'visible' => 1]);
        $this->driver->insert_query('threads', ['tid' => 12, 'fid' => 1, 'prefix' => 0, 'subject' => 'Pending thread', 'uid' => 42, 'username' => 'alice', 'firstpost' => 105, 'dateline' => $now - 100, 'lastpost' => $now - 100, 'lastposter' => 'alice', 'replies' => 0, 'views' => 0, 'closed' => '', 'sticky' => 0, 'poll' => 0, 'visible' => 0]);

        $this->driver->insert_query('posts', ['pid' => 101, 'tid' => 10, 'fid' => 1, 'replyto' => 0, 'subject' => 'First thread', 'uid' => 42, 'username' => 'alice', 'message' => 'First post body', 'dateline' => $now - 5000, 'edittime' => 0, 'includesig' => 0, 'smilieoff' => 0, 'visible' => 1]);
        $this->driver->insert_query('posts', ['pid' => 102, 'tid' => 10, 'fid' => 1, 'replyto' => 101, 'subject' => 'RE: First thread', 'uid' => 42, 'username' => 'alice', 'message' => 'Second [b]bold[/b] post', 'dateline' => $now - 10, 'edittime' => 0, 'includesig' => 0, 'smilieoff' => 0, 'visible' => 1]);
        $this->driver->insert_query('posts', ['pid' => 103, 'tid' => 10, 'fid' => 1, 'replyto' => 0, 'subject' => 'Pending reply', 'uid' => 42, 'username' => 'alice', 'message' => 'Mod queue', 'dateline' => $now - 5, 'edittime' => 0, 'includesig' => 0, 'smilieoff' => 0, 'visible' => 0]);

        $this->driver->insert_query('announcements', ['aid' => 1, 'fid' => -1, 'uid' => 42, 'subject' => 'Global notice', 'message' => '[b]Welcome![/b]', 'startdate' => $now - 100, 'enddate' => 0]);
        $this->driver->insert_query('threadsubscriptions', ['sid' => 1, 'uid' => 42, 'tid' => 10, 'notification' => 1]);
        $this->driver->insert_query('privatemessages', ['pmid' => 301, 'uid' => 42, 'toid' => 42, 'fromid' => 42, 'folder' => 1, 'subject' => 'Hi', 'message' => '[i]Hello PM[/i]', 'dateline' => $now - 50, 'status' => 1, 'recipients' => serialize(['to' => [42]])]);

        $GLOBALS['cache'] = new class {
            /** @return array<int|string, mixed> */
            public function read(string $name): array
            {
                return match ($name) {
                    'forums' => [
                        1 => ['fid' => 1, 'pid' => 0, 'disporder' => 2, 'name' => 'General', 'description' => 'General talk', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => '', 'unsearchable' => 0],
                        2 => ['fid' => 2, 'pid' => 0, 'disporder' => 1, 'name' => 'News', 'description' => 'Board news', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => '', 'unsearchable' => 0],
                        3 => ['fid' => 3, 'pid' => 0, 'disporder' => 3, 'name' => 'Secret', 'description' => 'Protected', 'type' => 'f', 'active' => 1, 'open' => 1, 'linkto' => '', 'password' => 'secret', 'unsearchable' => 0],
                    ],
                    'threadprefixes' => [
                        1 => ['pid' => 1, 'prefix' => 'Solved', 'displaystyle' => '<span>Solved</span>', 'forums' => '-1', 'groups' => '-1'],
                    ],
                    'stats' => [
                        'numthreads' => 12,
                        'numposts' => 45,
                        'numusers' => 8,
                        'lastusername' => 'alice',
                    ],
                    default => [],
                };
            }
        };

        $GLOBALS['session'] = new \session();
        $GLOBALS['session']->ipaddress = '203.0.113.10';
        $GLOBALS['session']->packedip = my_inet_pton('203.0.113.10');
        $GLOBALS['session']->uid = 42;

        $GLOBALS['mybb'] = (object) [
            'settings' => [
                'bbname' => 'Test Forum',
                'bburl' => 'https://forum.example',
                'enablepms' => 1,
                'minsearchword' => 2,
                'searchfloodtime' => 0,
                'threadreadcut' => 7,
                'edittimelimit' => 0,
                'mybb_mcp_write_limit' => '20',
                'mybb_mcp_search_limit' => '20',
            ],
            'user' => [
                'uid' => 42,
                'username' => 'alice',
                'usergroup' => 2,
                'additionalgroups' => '',
                'displaygroup' => 2,
                'regdate' => $now - 100000,
                'lastvisit' => $now - 3600,
                'postnum' => 10,
                'pms_total' => 1,
                'pms_unread' => 0,
                'pmfolders' => '',
                'timezone' => '0',
                'language' => 'english',
                'suspendposting' => 0,
            ],
            'usergroup' => [
                'canview' => 1,
                'cansearch' => 1,
                'canusepms' => 1,
                'cansendpms' => 1,
                'canviewprofiles' => 1,
                'canviewmemberlist' => 1,
            ],
        ];
    }
}
