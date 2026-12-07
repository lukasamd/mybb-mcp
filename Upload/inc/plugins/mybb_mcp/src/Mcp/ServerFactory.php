<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Mcp\Schema\Content\PromptMessage;
use Mcp\Schema\Content\TextContent;
use Mcp\Schema\Enum\Role;
use Mcp\Schema\ToolAnnotations;
use Mcp\Server;
use Mcp\Server\Builder;
use MybbMcp\Auth\UserContext;
use MybbMcp\Config\Scopes;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Mybb\AccountTools;
use MybbMcp\Mybb\ForumAccess;
use MybbMcp\Mybb\ForumTools;
use MybbMcp\Mybb\ModerationTools;
use MybbMcp\Mybb\WriteTools;

final class ServerFactory
{
    public function create(UserContext $context, string $ownerHash): Server
    {
        $database = MybbDatabase::fromGlobals();
        $access = new ForumAccess();
        $forum = new ForumTools($access, $database, $context->isGuest());
        $account = new AccountTools($access);
        $write = new WriteTools($context, $access, $account, $database);
        $moderation = new ModerationTools($context, $access, $database);
        $builder = Server::builder()
            ->setServerInfo('MyBB MCP Server', '2.1.0')
            ->setInstructions('Use list tools before detail tools. list_threads defaults to most recently active threads. Content fields ending in _mycode contain raw MyBB MyCode; pass format="plain_text" where supported for stripped text. Read tools and resources never mark content as read.')
            ->setSession(new MybbSessionStore($database, $ownerHash), gcProbability: 1, gcDivisor: 100);

        if ($context->hasScope(Scopes::FORUM_READ)) {
            $this->readTools($builder, $forum);
            $this->readResources($builder, $forum);
            $this->forumPrompts($builder);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::PROFILE_READ)) {
            $this->tool($builder, 'get_current_user', 'Get current user', 'Return the profile of the authorizing MyBB account.', fn (): array => $account->getCurrentUser(), []);
            if (Settings::toolEnabled('get_current_user')) {
                $builder->addResource(
                    fn (): array => $account->getCurrentUser(),
                    'mybb://me',
                    'current_user',
                    'Current MyBB User',
                    'Profile summary of the authenticated MyBB account.',
                    'application/json',
                );
            }
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::FORUM_READ)) {
            $this->tool($builder, 'list_recent_threads', 'List recent threads', 'List threads updated since the last visit or in the last 24 hours, ordered by latest activity.', fn (string $mode = 'new', ?string $cursor = null, int $limit = 20): array => $account->listRecentThreads($mode, $cursor, $limit), [
                'mode' => ['type' => 'string', 'enum' => ['new', 'today'], 'default' => 'new'],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
            $this->tool($builder, 'list_subscribed_threads', 'List subscribed threads', 'List accessible subscribed threads and their unread state, ordered by latest activity.', fn (?string $cursor = null, int $limit = 20): array => $account->listSubscribedThreads($cursor, $limit), ['cursor' => $this->nullableString(), 'limit' => $this->limitSchema()]);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::PM_READ)) {
            $this->tool($builder, 'list_private_message_folders', 'List private-message folders', 'List PM folders without changing message state.', fn (): array => $account->listPrivateMessageFolders(), []);
            $this->tool($builder, 'list_private_messages', 'List private messages', 'List messages in one PM folder without marking them read.', fn (int $folder_id = 0, ?string $cursor = null, int $limit = 20): array => $account->listPrivateMessages($folder_id, $cursor, $limit), [
                'folder_id' => ['type' => 'integer', 'minimum' => 0, 'default' => 0],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
            $this->tool($builder, 'get_private_message', 'Get private message', 'Return a PM owned by the current account without marking it read.', fn (int $message_id, string $format = 'mycode'): array => $account->getPrivateMessage($message_id, $format), [
                'message_id' => $this->idSchema(),
                'format' => $this->formatSchema(),
            ], ['message_id']);
            $builder->addPrompt(
                fn (): array => [
                    new PromptMessage(
                        Role::User,
                        new TextContent('List my unread private messages using list_private_messages(folder_id=1), fetch each unread message with get_private_message(format="plain_text"), and summarize action items, sender, and urgency without marking any message as read.'),
                    ),
                ],
                'triage_unread_pms',
                'Triage unread private messages',
                'Summarize unread private messages and highlight action items.',
            );
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::FORUM_WRITE)) {
            $this->writeTool($builder, 'create_thread', 'Create thread', 'Create a new thread using raw MyCode.', fn (int $forum_id, string $subject, string $message_mycode, string $idempotency_key, ?int $prefix_id = null, string $subscription = 'none'): array => $write->createThread($forum_id, $subject, $message_mycode, $idempotency_key, $prefix_id, $subscription), [
                'forum_id' => $this->idSchema(),
                'subject' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 85],
                'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535],
                'idempotency_key' => $this->keySchema(),
                'prefix_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
                'subscription' => ['type' => 'string', 'enum' => ['none', 'no_notification', 'email', 'pm'], 'default' => 'none'],
            ], ['forum_id', 'subject', 'message_mycode', 'idempotency_key']);
            $this->writeTool($builder, 'create_post', 'Create post', 'Reply to a thread using raw MyCode.', fn (int $thread_id, string $message_mycode, string $idempotency_key, ?int $reply_to_post_id = null): array => $write->createPost($thread_id, $message_mycode, $idempotency_key, $reply_to_post_id), [
                'thread_id' => $this->idSchema(),
                'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535],
                'idempotency_key' => $this->keySchema(),
                'reply_to_post_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
            ], ['thread_id', 'message_mycode', 'idempotency_key']);
            $this->writeTool($builder, 'edit_post', 'Edit post', 'Edit an existing post (own post within edit time limit or with moderator permission).', fn (int $post_id, string $message_mycode, string $idempotency_key, ?string $subject = null, ?string $edit_reason = null): array => $write->editPost($post_id, $message_mycode, $idempotency_key, $subject, $edit_reason), [
                'post_id' => $this->idSchema(),
                'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535],
                'idempotency_key' => $this->keySchema(),
                'subject' => ['type' => ['string', 'null'], 'minLength' => 1, 'maxLength' => 85, 'default' => null],
                'edit_reason' => ['type' => ['string', 'null'], 'maxLength' => 150, 'default' => null],
            ], ['post_id', 'message_mycode', 'idempotency_key']);
            $this->writeTool($builder, 'subscribe_thread', 'Subscribe to thread', 'Subscribe the current account to a thread.', fn (int $thread_id, string $idempotency_key, string $notification = 'none'): array => $write->subscribeThread($thread_id, $idempotency_key, $notification), [
                'thread_id' => $this->idSchema(),
                'idempotency_key' => $this->keySchema(),
                'notification' => ['type' => 'string', 'enum' => ['none', 'email', 'private_message'], 'default' => 'none'],
            ], ['thread_id', 'idempotency_key']);
            $this->writeTool($builder, 'unsubscribe_thread', 'Unsubscribe from thread', 'Remove a thread subscription for the current account.', fn (int $thread_id, string $idempotency_key): array => $write->unsubscribeThread($thread_id, $idempotency_key), [
                'thread_id' => $this->idSchema(),
                'idempotency_key' => $this->keySchema(),
            ], ['thread_id', 'idempotency_key']);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::PM_WRITE)) {
            $this->writeTool($builder, 'send_private_message', 'Send private message', 'Send a PM to MyBB usernames and save a sent copy.', fn (array $to_usernames, string $subject, string $message_mycode, string $idempotency_key, array $bcc_usernames = []): array => $write->sendPrivateMessage(array_values(array_map('strval', $to_usernames)), $subject, $message_mycode, $idempotency_key, array_values(array_map('strval', $bcc_usernames))), [
                'to_usernames' => ['type' => 'array', 'minItems' => 1, 'maxItems' => 20, 'uniqueItems' => true, 'items' => ['type' => 'string', 'minLength' => 1]],
                'subject' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 85],
                'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535],
                'idempotency_key' => $this->keySchema(),
                'bcc_usernames' => ['type' => 'array', 'maxItems' => 20, 'uniqueItems' => true, 'items' => ['type' => 'string', 'minLength' => 1], 'default' => []],
            ], ['to_usernames', 'subject', 'message_mycode', 'idempotency_key']);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::MOD_READ)) {
            $this->tool($builder, 'list_unapproved_threads', 'List unapproved threads', 'List unapproved threads in forums where the current account can moderate.', fn (?int $forum_id = null, ?string $cursor = null, int $limit = 20): array => $moderation->listUnapprovedThreads($forum_id, $cursor, $limit), [
                'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
            $this->tool($builder, 'list_unapproved_posts', 'List unapproved posts', 'List unapproved posts in forums where the current account can moderate.', fn (?int $forum_id = null, ?int $thread_id = null, ?string $cursor = null, int $limit = 20): array => $moderation->listUnapprovedPosts($forum_id, $thread_id, $cursor, $limit), [
                'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
                'thread_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::MOD_WRITE)) {
            $this->writeTool($builder, 'moderate_thread', 'Moderate thread', 'Approve, unapprove, close, open, stick, or unstick a thread using native MyBB moderation.', fn (int $thread_id, string $action, string $idempotency_key): array => $moderation->moderateThread($thread_id, $action, $idempotency_key), [
                'thread_id' => $this->idSchema(),
                'action' => ['type' => 'string', 'enum' => ['approve', 'unapprove', 'close', 'open', 'stick', 'unstick']],
                'idempotency_key' => $this->keySchema(),
            ], ['thread_id', 'action', 'idempotency_key']);
            $this->writeTool($builder, 'moderate_post', 'Moderate post', 'Approve or unapprove a post using native MyBB moderation.', fn (int $post_id, string $action, string $idempotency_key): array => $moderation->moderatePost($post_id, $action, $idempotency_key), [
                'post_id' => $this->idSchema(),
                'action' => ['type' => 'string', 'enum' => ['approve', 'unapprove']],
                'idempotency_key' => $this->keySchema(),
            ], ['post_id', 'action', 'idempotency_key']);
        }

        return $builder->build();
    }

    private function readTools(Builder $builder, ForumTools $forum): void
    {
        global $mybb;

        $minSearchLength = max(2, min(20, (int) ($mybb->settings['minsearchword'] ?? 3)));
        $this->tool($builder, 'list_forums', 'List forums', 'List forums readable by this MyBB identity in board display order. Password-protected trees are excluded.', fn (?string $cursor = null, int $limit = 20): array => $forum->listForums($cursor, $limit), ['cursor' => $this->nullableString(), 'limit' => $this->limitSchema()]);
        $threadOrder = [
            'sort' => ['type' => 'string', 'enum' => ['last_post', 'created', 'subject', 'replies', 'views'], 'default' => 'last_post'],
            'direction' => ['type' => 'string', 'enum' => ['asc', 'desc'], 'default' => 'desc'],
        ];
        $this->tool($builder, 'list_threads', 'List threads', 'List accessible threads in a forum. Sort by last activity, creation time, subject, replies, or views.', fn (int $forum_id, ?string $cursor = null, int $limit = 20, string $sort = 'last_post', string $direction = 'desc'): array => $forum->listThreads($forum_id, $cursor, $limit, $sort, $direction), [
            'forum_id' => $this->idSchema(), 'sort' => $threadOrder['sort'], 'direction' => $threadOrder['direction'], 'cursor' => $this->nullableString(), 'limit' => $this->limitSchema(),
        ], ['forum_id']);
        $this->tool($builder, 'search_threads', 'Search threads', 'Search accessible, searchable forums in thread titles or in titles and post bodies.', fn (string $query, string $search_in = 'titles', ?int $forum_id = null, string $sort = 'last_post', string $direction = 'desc', ?string $cursor = null, int $limit = 20): array => $forum->searchThreads($query, $search_in, $forum_id, $sort, $direction, $cursor, $limit), [
            'query' => ['type' => 'string', 'minLength' => $minSearchLength, 'maxLength' => 100],
            'search_in' => ['type' => 'string', 'enum' => ['titles', 'titles_and_posts'], 'default' => 'titles'],
            'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
            'sort' => $threadOrder['sort'], 'direction' => $threadOrder['direction'], 'cursor' => $this->nullableString(), 'limit' => $this->limitSchema(),
        ], ['query']);
        $this->tool($builder, 'get_thread', 'Get thread', 'Return one accessible thread.', fn (int $thread_id): array => $forum->getThread($thread_id), ['thread_id' => $this->idSchema()], ['thread_id']);
        $this->tool($builder, 'list_posts', 'List posts', 'List accessible posts in a thread ordered by post time (ascending or descending), with optional since timestamp and text format.', fn (int $thread_id, ?string $cursor = null, int $limit = 20, string $direction = 'asc', ?string $since = null, string $format = 'mycode'): array => $forum->listPosts($thread_id, $cursor, $limit, $direction, $since, $format), [
            'thread_id' => $this->idSchema(),
            'direction' => ['type' => 'string', 'enum' => ['asc', 'desc'], 'default' => 'asc'],
            'since' => $this->nullableString(),
            'format' => $this->formatSchema(),
            'cursor' => $this->nullableString(),
            'limit' => $this->limitSchema(),
        ], ['thread_id']);
        $this->tool($builder, 'get_post', 'Get post', 'Return one accessible post with raw MyCode or stripped plain text.', fn (int $post_id, string $format = 'mycode'): array => $forum->getPost($post_id, $format), [
            'post_id' => $this->idSchema(),
            'format' => $this->formatSchema(),
        ], ['post_id']);
        $this->tool($builder, 'list_announcements', 'List announcements', 'List active global and accessible forum announcements.', fn (?int $forum_id = null, ?string $cursor = null, int $limit = 20, string $format = 'mycode'): array => $forum->listAnnouncements($forum_id, $cursor, $limit, $format), [
            'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
            'format' => $this->formatSchema(),
            'cursor' => $this->nullableString(),
            'limit' => $this->limitSchema(),
        ]);
        $this->tool($builder, 'get_board_stats', 'Get board statistics', 'Return overall board metadata and thread/post/member counts.', fn (): array => $forum->getBoardStats(), []);
        $this->tool($builder, 'list_thread_prefixes', 'List thread prefixes', 'List thread prefixes available to the current account, optionally filtered by forum.', fn (?int $forum_id = null): array => $forum->listThreadPrefixes($forum_id), [
            'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
        ]);
        $this->tool($builder, 'get_user', 'Get user profile', 'Return public profile fields for a forum user.', fn (int $user_id): array => $forum->getUser($user_id), ['user_id' => $this->idSchema()], ['user_id']);
        $this->tool($builder, 'search_users', 'Search users', 'Search public forum members by username.', fn (string $query, ?string $cursor = null, int $limit = 20): array => $forum->searchUsers($query, $cursor, $limit), [
            'query' => ['type' => 'string', 'minLength' => 2, 'maxLength' => 80],
            'cursor' => $this->nullableString(),
            'limit' => $this->limitSchema(),
        ], ['query']);
        $this->tool($builder, 'list_user_threads', 'List user threads', 'List accessible threads authored by a user.', fn (int $user_id, ?string $cursor = null, int $limit = 20, string $sort = 'last_post', string $direction = 'desc'): array => $forum->listUserThreads($user_id, $cursor, $limit, $sort, $direction), [
            'user_id' => $this->idSchema(),
            'sort' => $threadOrder['sort'],
            'direction' => $threadOrder['direction'],
            'cursor' => $this->nullableString(),
            'limit' => $this->limitSchema(),
        ], ['user_id']);
        $this->tool($builder, 'list_user_posts', 'List user posts', 'List accessible posts authored by a user in reverse chronological order.', fn (int $user_id, ?string $cursor = null, int $limit = 20, string $format = 'mycode'): array => $forum->listUserPosts($user_id, $cursor, $limit, $format), [
            'user_id' => $this->idSchema(),
            'format' => $this->formatSchema(),
            'cursor' => $this->nullableString(),
            'limit' => $this->limitSchema(),
        ], ['user_id']);
    }

    private function readResources(Builder $builder, ForumTools $forum): void
    {
        if (Settings::toolEnabled('get_board_stats')) {
            $builder->addResource(
                fn (): array => $forum->getBoardStats(),
                'mybb://board/stats',
                'board_stats',
                'Board Statistics',
                'Overall MyBB board metadata and statistics.',
                'application/json',
            );
        }
        if (Settings::toolEnabled('list_forums')) {
            $builder->addResource(
                fn (): array => $forum->listForums(null, 50),
                'mybb://forums',
                'forums',
                'Accessible Forums',
                'Top-level listing of accessible MyBB forums and categories.',
                'application/json',
            );
        }
        if (Settings::toolEnabled('get_thread')) {
            $builder->addResourceTemplate(
                fn (int $thread_id): array => $forum->getThread($thread_id),
                'mybb://thread/{thread_id}',
                'thread',
                'Forum Thread',
                'Metadata for an accessible MyBB thread by ID.',
                'application/json',
            );
        }
        if (Settings::toolEnabled('get_post')) {
            $builder->addResourceTemplate(
                fn (int $post_id): array => $forum->getPost($post_id),
                'mybb://post/{post_id}',
                'post',
                'Forum Post',
                'Details and MyCode body of an accessible MyBB post by ID.',
                'application/json',
            );
        }
    }

    private function forumPrompts(Builder $builder): void
    {
        $builder->addPrompt(
            fn (int $thread_id, string $focus = ''): array => [
                new PromptMessage(
                    Role::User,
                    new TextContent('Fetch thread '.$thread_id.' with get_thread and its posts with list_posts(direction="asc", format="plain_text"). Summarize the discussion, key decisions, open questions, and active participants.'.($focus !== '' ? ' Focus specifically on: '.$focus : '')),
                ),
            ],
            'summarize_thread',
            'Summarize forum thread',
            'Produce a structured summary of a MyBB thread.',
        );
        $builder->addPrompt(
            fn (int $thread_id, string $tone = 'helpful', string $key_points = ''): array => [
                new PromptMessage(
                    Role::User,
                    new TextContent('Read thread '.$thread_id.' using get_thread and list_posts(direction="desc", limit=20) to review the latest replies, then draft a '.$tone.' reply in valid MyBB MyCode. Do NOT post it until the user approves.'.($key_points !== '' ? ' Key points to cover: '.$key_points : '')),
                ),
            ],
            'draft_reply',
            'Draft thread reply',
            'Draft a MyCode reply to an existing forum thread for user review.',
        );
        $builder->addPrompt(
            fn (int $forum_id, int $limit = 15): array => [
                new PromptMessage(
                    Role::User,
                    new TextContent('Call list_threads(forum_id='.$forum_id.', sort="last_post", direction="desc", limit='.max(1, min(50, $limit)).') and create a concise activity digest highlighting the most active discussions, unanswered questions, and pinned topics.'),
                ),
            ],
            'forum_digest',
            'Forum activity digest',
            'Create a digest of recent activity in a forum.',
        );
    }

    /** @param \Closure $handler
     *  @param array<string, mixed> $properties
     *  @param list<string> $required
     */
    private function tool(Builder $builder, string $name, string $title, string $description, \Closure $handler, array $properties, array $required = []): void
    {
        if (!Settings::toolEnabled($name)) {
            return;
        }
        $builder->addTool($handler, $name, $title, $description, new ToolAnnotations(readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false), $this->objectSchema($properties, $required));
    }

    /** @param \Closure $handler
     *  @param array<string, mixed> $properties
     *  @param list<string> $required
     */
    private function writeTool(Builder $builder, string $name, string $title, string $description, \Closure $handler, array $properties, array $required): void
    {
        if (!Settings::toolEnabled($name)) {
            return;
        }
        $builder->addTool($handler, $name, $title, $description, new ToolAnnotations(readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false), $this->objectSchema($properties, $required));
    }

    /** @param array<string, mixed> $properties
     *  @param list<string> $required
     *  @return array<string, mixed>
     */
    private function objectSchema(array $properties, array $required): array
    {
        $schema = ['type' => 'object', 'properties' => $properties, 'additionalProperties' => false];
        if ($required !== []) {
            $schema['required'] = $required;
        }
        return $schema;
    }

    /** @return array<string, mixed> */
    private function idSchema(): array { return ['type' => 'integer', 'minimum' => 1]; }
    /** @return array<string, mixed> */
    private function limitSchema(): array { return ['type' => 'integer', 'minimum' => 1, 'maximum' => 50, 'default' => 20]; }
    /** @return array<string, mixed> */
    private function nullableString(): array { return ['type' => ['string', 'null']]; }
    /** @return array<string, mixed> */
    private function formatSchema(): array { return ['type' => 'string', 'enum' => ['mycode', 'plain_text'], 'default' => 'mycode']; }
    /** @return array<string, mixed> */
    private function keySchema(): array { return ['type' => 'string', 'minLength' => 8, 'maxLength' => 128, 'pattern' => '^[A-Za-z0-9._:-]+$']; }
}
