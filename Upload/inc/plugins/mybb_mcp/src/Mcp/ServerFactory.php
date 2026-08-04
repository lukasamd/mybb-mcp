<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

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
use MybbMcp\Mybb\WriteTools;

final class ServerFactory
{
    public function create(UserContext $context, string $ownerHash): Server
    {
        $database = MybbDatabase::fromGlobals();
        $access = new ForumAccess();
        $forum = new ForumTools($access);
        $account = new AccountTools($access);
        $write = new WriteTools($context, $access, $account, $database);
        $builder = Server::builder()
            ->setServerInfo('MyBB MCP Server', '1.1.0')
            ->setInstructions('Use list tools before detail tools. list_threads defaults to most recently active threads. Content fields ending in _mycode contain raw MyBB MyCode. Read tools never mark content as read.')
            ->setSession(new MybbSessionStore($database, $ownerHash), gcProbability: 1, gcDivisor: 100);

        if ($context->hasScope(Scopes::FORUM_READ)) {
            $this->readTools($builder, $forum);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::PROFILE_READ)) {
            $this->tool($builder, 'get_current_user', 'Get current user', 'Return the profile of the authorizing MyBB account.', fn (): array => $account->getCurrentUser(), []);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::FORUM_READ)) {
            $this->tool($builder, 'list_recent_threads', 'List recent threads', 'List threads updated since the last visit or in the last 24 hours.', fn (string $mode = 'new', ?string $cursor = null, int $limit = 20): array => $account->listRecentThreads($mode, $cursor, $limit), [
                'mode' => ['type' => 'string', 'enum' => ['new', 'today'], 'default' => 'new'],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
            $this->tool($builder, 'list_subscribed_threads', 'List subscribed threads', 'List accessible subscribed threads and their unread state.', fn (?string $cursor = null, int $limit = 20): array => $account->listSubscribedThreads($cursor, $limit), ['cursor' => $this->nullableString(), 'limit' => $this->limitSchema()]);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::PM_READ)) {
            $this->tool($builder, 'list_private_message_folders', 'List private-message folders', 'List PM folders without changing message state.', fn (): array => $account->listPrivateMessageFolders(), []);
            $this->tool($builder, 'list_private_messages', 'List private messages', 'List messages in one PM folder without marking them read.', fn (int $folder_id = 0, ?string $cursor = null, int $limit = 20): array => $account->listPrivateMessages($folder_id, $cursor, $limit), [
                'folder_id' => ['type' => 'integer', 'minimum' => 0, 'default' => 0],
                'cursor' => $this->nullableString(),
                'limit' => $this->limitSchema(),
            ]);
            $this->tool($builder, 'get_private_message', 'Get private message', 'Return a PM owned by the current account without marking it read.', fn (int $message_id): array => $account->getPrivateMessage($message_id), ['message_id' => $this->idSchema()], ['message_id']);
        }
        if (!$context->isGuest() && $context->hasScope(Scopes::FORUM_WRITE)) {
            $this->writeTool($builder, 'create_thread', 'Create thread', 'Create a new thread using raw MyCode.', fn (int $forum_id, string $subject, string $message_mycode, string $idempotency_key): array => $write->createThread($forum_id, $subject, $message_mycode, $idempotency_key), [
                'forum_id' => $this->idSchema(), 'subject' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 85], 'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535], 'idempotency_key' => $this->keySchema(),
            ], ['forum_id', 'subject', 'message_mycode', 'idempotency_key']);
            $this->writeTool($builder, 'create_post', 'Create post', 'Reply to a thread using raw MyCode.', fn (int $thread_id, string $message_mycode, string $idempotency_key, ?int $reply_to_post_id = null): array => $write->createPost($thread_id, $message_mycode, $idempotency_key, $reply_to_post_id), [
                'thread_id' => $this->idSchema(), 'message_mycode' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 65535], 'idempotency_key' => $this->keySchema(), 'reply_to_post_id' => ['type' => ['integer', 'null'], 'minimum' => 1],
            ], ['thread_id', 'message_mycode', 'idempotency_key']);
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

        return $builder->build();
    }

    private function readTools(Builder $builder, ForumTools $forum): void
    {
        $this->tool($builder, 'list_forums', 'List forums', 'List forums readable by this MyBB identity. Password-protected trees are excluded.', fn (?string $cursor = null, int $limit = 20): array => $forum->listForums($cursor, $limit), ['cursor' => $this->nullableString(), 'limit' => $this->limitSchema()]);
        $threadOrder = [
            'sort' => ['type' => 'string', 'enum' => ['last_post', 'created', 'subject', 'replies', 'views'], 'default' => 'last_post'],
            'direction' => ['type' => 'string', 'enum' => ['asc', 'desc'], 'default' => 'desc'],
        ];
        $this->tool($builder, 'list_threads', 'List threads', 'List accessible threads in a forum. Sort by last activity, creation time, subject, replies, or views.', fn (int $forum_id, ?string $cursor = null, int $limit = 20, string $sort = 'last_post', string $direction = 'desc'): array => $forum->listThreads($forum_id, $cursor, $limit, $sort, $direction), [
            'forum_id' => $this->idSchema(), 'sort' => $threadOrder['sort'], 'direction' => $threadOrder['direction'], 'cursor' => $this->nullableString(), 'limit' => $this->limitSchema(),
        ], ['forum_id']);
        $this->tool($builder, 'search_threads', 'Search threads', 'Search accessible, searchable forums in thread titles or in titles and post bodies.', fn (string $query, string $search_in = 'titles', ?int $forum_id = null, string $sort = 'last_post', string $direction = 'desc', ?string $cursor = null, int $limit = 20): array => $forum->searchThreads($query, $search_in, $forum_id, $sort, $direction, $cursor, $limit), [
            'query' => ['type' => 'string', 'minLength' => 2, 'maxLength' => 100],
            'search_in' => ['type' => 'string', 'enum' => ['titles', 'titles_and_posts'], 'default' => 'titles'],
            'forum_id' => ['type' => ['integer', 'null'], 'minimum' => 1, 'default' => null],
            'sort' => $threadOrder['sort'], 'direction' => $threadOrder['direction'], 'cursor' => $this->nullableString(), 'limit' => $this->limitSchema(),
        ], ['query']);
        $this->tool($builder, 'get_thread', 'Get thread', 'Return one accessible thread.', fn (int $thread_id): array => $forum->getThread($thread_id), ['thread_id' => $this->idSchema()], ['thread_id']);
        $this->tool($builder, 'list_posts', 'List posts', 'List accessible posts in a thread in chronological order.', fn (int $thread_id, ?string $cursor = null, int $limit = 20): array => $forum->listPosts($thread_id, $cursor, $limit), ['thread_id' => $this->idSchema(), 'cursor' => $this->nullableString(), 'limit' => $this->limitSchema()], ['thread_id']);
        $this->tool($builder, 'get_post', 'Get post', 'Return one accessible post with raw MyCode.', fn (int $post_id): array => $forum->getPost($post_id), ['post_id' => $this->idSchema()], ['post_id']);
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
    private function keySchema(): array { return ['type' => 'string', 'minLength' => 8, 'maxLength' => 128, 'pattern' => '^[A-Za-z0-9._:-]+$']; }
}
