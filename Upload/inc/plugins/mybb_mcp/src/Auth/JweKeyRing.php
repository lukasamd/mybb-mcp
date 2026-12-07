<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Support\Base64Url;

final class JweKeyRing
{
    public const ACCESS = 'access';
    public const REFRESH = 'refresh';

    /** @param array<string, array{created_at: int, access: string, refresh: string}> $keys */
    public function __construct(
        private readonly string $activeKid,
        private readonly array $keys,
    ) {
        if (!self::validKid($activeKid) || !isset($keys[$activeKid])) {
            throw new JweKeyException('The JWE keyring has an invalid active key identifier.');
        }
        foreach ($keys as $kid => $key) {
            if (!self::validKid($kid) || !isset($key['created_at'], $key['access'], $key['refresh'])
                || !is_int($key['created_at']) || !is_string($key['access']) || !is_string($key['refresh'])
                || strlen($key['access']) !== 32 || strlen($key['refresh']) !== 32) {
                throw new JweKeyException('The JWE keyring contains invalid key material.');
            }
        }
    }

    public function activeKid(): string
    {
        return $this->activeKid;
    }

    public function activeKey(string $purpose): string
    {
        $key = $this->key($this->activeKid, $purpose);
        if ($key === null) {
            throw new JweKeyException('The active JWE key is unavailable.');
        }

        return $key;
    }

    public function key(string $kid, string $purpose): ?string
    {
        if (!in_array($purpose, [self::ACCESS, self::REFRESH], true) || !isset($this->keys[$kid])) {
            return null;
        }

        return $this->keys[$kid][$purpose];
    }

    /** @return array<string, array{created_at: int, active: bool}> */
    public function keysMetadata(): array
    {
        $result = [];
        foreach ($this->keys as $kid => $key) {
            $result[$kid] = [
                'created_at' => $key['created_at'],
                'active' => $kid === $this->activeKid,
            ];
        }

        return $result;
    }

    public function withRotatedKey(string $kid, string $access, string $refresh, int $createdAt): self
    {
        $keys = $this->keys;
        $keys[$kid] = [
            'created_at' => $createdAt,
            'access' => $access,
            'refresh' => $refresh,
        ];

        return new self($kid, $keys);
    }

    /** @return array{ring: self, pruned: int} */
    public function withoutRetiredKeys(int $olderThanTimestamp): array
    {
        $kept = [];
        $pruned = 0;
        foreach ($this->keys as $kid => $key) {
            if ($kid === $this->activeKid || $key['created_at'] >= $olderThanTimestamp) {
                $kept[$kid] = $key;
            } else {
                ++$pruned;
            }
        }

        return ['ring' => new self($this->activeKid, $kept), 'pruned' => $pruned];
    }

    /** @return array{version: int, active_kid: string, keys: array<string, array{created_at: int, access: string, refresh: string}>} */
    public function serialize(): array
    {
        $keys = [];
        foreach ($this->keys as $kid => $key) {
            $keys[$kid] = [
                'created_at' => $key['created_at'],
                'access' => Base64Url::encode($key['access']),
                'refresh' => Base64Url::encode($key['refresh']),
            ];
        }

        return ['version' => 1, 'active_kid' => $this->activeKid, 'keys' => $keys];
    }

    /** @param array<string, mixed> $data */
    public static function deserialize(array $data): self
    {
        if (($data['version'] ?? null) !== 1 || !is_string($data['active_kid'] ?? null)
            || !is_array($data['keys'] ?? null) || $data['keys'] === []) {
            throw new JweKeyException('The JWE keyring format is invalid.');
        }

        $keys = [];
        foreach ($data['keys'] as $kid => $key) {
            if (!is_string($kid) || !is_array($key) || !is_int($key['created_at'] ?? null)
                || !is_string($key['access'] ?? null) || !is_string($key['refresh'] ?? null)) {
                throw new JweKeyException('The JWE keyring format is invalid.');
            }
            $access = Base64Url::decode($key['access']);
            $refresh = Base64Url::decode($key['refresh']);
            if ($access === null || $refresh === null) {
                throw new JweKeyException('The JWE keyring contains invalid encoding.');
            }
            $keys[$kid] = ['created_at' => $key['created_at'], 'access' => $access, 'refresh' => $refresh];
        }

        return new self($data['active_kid'], $keys);
    }

    private static function validKid(string $kid): bool
    {
        return strlen($kid) === 22 && preg_match('/^[A-Za-z0-9_-]+$/D', $kid) === 1;
    }
}
