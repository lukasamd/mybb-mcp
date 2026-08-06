<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;

final class OAuthTokenMigration
{
    public function __construct(private readonly MybbDatabase $database)
    {
    }

    public function invalidateForNewKey(): void
    {
        $now = Clock::now();
        $this->database->update(
            'oauth_families',
            ['revoked_at' => $now, 'revoke_reason' => 'encryption_key_changed'],
            'revoked_at=0',
        );
        $this->database->update('oauth_access_tokens', ['revoked_at' => $now], 'revoked_at=0');
        $this->database->update('oauth_refresh_tokens', ['revoked_at' => $now], 'revoked_at=0');
    }
}
