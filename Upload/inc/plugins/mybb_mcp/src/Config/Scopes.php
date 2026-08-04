<?php

declare(strict_types=1);

namespace MybbMcp\Config;

final class Scopes
{
    public const FORUM_READ = 'forum:read';
    public const FORUM_WRITE = 'forum:write';
    public const PM_READ = 'pm:read';
    public const PM_WRITE = 'pm:write';
    public const PROFILE_READ = 'profile:read';
    public const OFFLINE_ACCESS = 'offline_access';

    /** @return list<string> */
    public static function all(bool $includeOffline = true): array
    {
        $scopes = [
            self::FORUM_READ,
            self::FORUM_WRITE,
            self::PM_READ,
            self::PM_WRITE,
            self::PROFILE_READ,
        ];

        if ($includeOffline) {
            $scopes[] = self::OFFLINE_ACCESS;
        }

        return $scopes;
    }

    /** @param string|list<string> $scopes
     *  @return list<string>
     */
    public static function normalize(string|array $scopes): array
    {
        $values = is_array($scopes) ? $scopes : preg_split('/\s+/', trim($scopes));
        $allowed = array_flip(self::all());
        $result = [];

        foreach ($values ?: [] as $scope) {
            if (is_string($scope) && isset($allowed[$scope])) {
                $result[$scope] = true;
            }
        }

        return array_keys($result);
    }

    public static function isValid(string $scopes): bool
    {
        $values = preg_split('/\s+/', trim($scopes), -1, PREG_SPLIT_NO_EMPTY) ?: [];

        return $values !== [] && array_diff($values, self::all()) === [];
    }
}
