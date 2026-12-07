<?php

declare(strict_types=1);

namespace MybbMcp\Config;

final class Settings
{
    public const TOOL_NAMES = [
        'list_forums',
        'list_threads',
        'search_threads',
        'get_thread',
        'list_posts',
        'get_post',
        'list_announcements',
        'get_board_stats',
        'list_thread_prefixes',
        'get_user',
        'search_users',
        'list_user_threads',
        'list_user_posts',
        'get_current_user',
        'list_recent_threads',
        'list_subscribed_threads',
        'list_private_message_folders',
        'list_private_messages',
        'get_private_message',
        'send_private_message',
        'create_thread',
        'create_post',
        'edit_post',
        'subscribe_thread',
        'unsubscribe_thread',
        'list_unapproved_threads',
        'list_unapproved_posts',
        'moderate_thread',
        'moderate_post',
    ];

    public const DEFAULT_DISABLED_TOOLS = [
        'list_unapproved_threads',
        'list_unapproved_posts',
        'moderate_thread',
        'moderate_post',
    ];

    public static function enabled(): bool
    {
        global $cache;

        if (!self::bool('mybb_mcp_enabled', false)) {
            return false;
        }
        $plugins = is_object($cache) && method_exists($cache, 'read') ? $cache->read('plugins') : null;

        return is_array($plugins)
            && isset($plugins['active'])
            && is_array($plugins['active'])
            && in_array('mybb_mcp', $plugins['active'], true);
    }

    public static function publicEnabled(): bool
    {
        return self::bool('mybb_mcp_public_enabled', false);
    }

    public static function cimdEnabled(): bool
    {
        return self::bool('mybb_mcp_cimd_enabled', true);
    }

    /** @return list<string> */
    public static function cimdAllowedHosts(): array
    {
        return array_map(
            static fn (string $host): string => str_starts_with($host, '[') ? trim($host, '[]') : $host,
            self::normalizedHosts(self::value('mybb_mcp_cimd_allowed_hosts', '')),
        );
    }

    public static function cimdFetchLimit(): int
    {
        return self::boundedInt('mybb_mcp_cimd_fetch_limit', 10, 1, 120);
    }

    public static function toolEnabled(string $name): bool
    {
        return in_array($name, self::TOOL_NAMES, true)
            && self::bool('mybb_mcp_tool_'.$name, !in_array($name, self::DEFAULT_DISABLED_TOOLS, true));
    }

    public static function moderationReadEnabled(): bool
    {
        return self::toolEnabled('list_unapproved_threads') || self::toolEnabled('list_unapproved_posts');
    }

    public static function moderationWriteEnabled(): bool
    {
        return self::toolEnabled('moderate_thread') || self::toolEnabled('moderate_post');
    }

    public static function moderationEnabled(): bool
    {
        return self::moderationReadEnabled() || self::moderationWriteEnabled();
    }

    public static function publicBodySearchEnabled(): bool
    {
        return self::bool('mybb_mcp_public_body_search', false);
    }

    public static function searchLimit(): int
    {
        return self::boundedInt('mybb_mcp_search_limit', 20, 1, 300);
    }

    public static function auditRetentionDays(): int
    {
        return self::boundedInt('mybb_mcp_audit_retention_days', 90, 0, 3650);
    }

    /** @return list<int> */
    public static function allowedGroups(): array
    {
        $value = self::value('mybb_mcp_allowed_groups', '2');
        $groups = array_map('intval', preg_split('/\s*,\s*/', $value, -1, PREG_SPLIT_NO_EMPTY) ?: []);

        return array_values(array_unique(array_filter($groups, static fn (int $gid): bool => $gid > 0)));
    }

    public static function allGroupsAllowed(): bool
    {
        return trim(self::value('mybb_mcp_allowed_groups', '2')) === '-1';
    }

    public static function userInAllowedGroup(int $primaryGroup, string $additionalGroups): bool
    {
        if (self::allGroupsAllowed()) {
            return true;
        }

        $userGroups = [$primaryGroup];
        foreach (explode(',', $additionalGroups) as $group) {
            if ((int) $group > 0) {
                $userGroups[] = (int) $group;
            }
        }

        return array_intersect(array_values(array_unique($userGroups)), self::allowedGroups()) !== [];
    }

    /** @return list<string> */
    public static function allowedHttpHosts(): array
    {
        return self::normalizedHosts(self::value('mybb_mcp_allowed_http_hosts', ''));
    }

    /** @return list<string> */
    private static function normalizedHosts(string $value): array
    {
        $hosts = [];

        foreach (preg_split('/[\s,]+/', strtolower($value), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $host) {
            $host = rtrim(trim($host), '.');
            if (preg_match('/^(?:[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?|\[[0-9a-f:]+\])$/', $host) === 1) {
                $hosts[] = $host;
            }
        }

        return array_values(array_unique($hosts));
    }

    public static function accessTokenTtl(): int
    {
        return self::boundedInt('mybb_mcp_access_token_ttl', 3600, 300, 86400);
    }

    public static function refreshTokenTtl(): int
    {
        return self::boundedInt('mybb_mcp_refresh_token_ttl', 2592000, 3600, 7776000);
    }

    public static function requestLimit(): int
    {
        return self::boundedInt('mybb_mcp_request_limit', 120, 10, 5000);
    }

    public static function writeLimit(): int
    {
        return self::boundedInt('mybb_mcp_write_limit', 20, 1, 1000);
    }

    private static function bool(string $name, bool $default): bool
    {
        return in_array(strtolower(self::value($name, $default ? '1' : '0')), ['1', 'yes', 'true', 'on'], true);
    }

    private static function boundedInt(string $name, int $default, int $min, int $max): int
    {
        return max($min, min($max, (int) self::value($name, (string) $default)));
    }

    private static function value(string $name, string $default): string
    {
        global $mybb;

        if (isset($mybb->settings[$name])) {
            return (string) $mybb->settings[$name];
        }

        return $default;
    }
}
