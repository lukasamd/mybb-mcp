<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Support\Base64Url;

final class Pkce
{
    public static function validChallenge(string $challenge): bool
    {
        return strlen($challenge) === 43 && preg_match('/^[A-Za-z0-9_-]{43}$/D', $challenge) === 1;
    }

    public static function verify(string $verifier, string $challenge): bool
    {
        if (strlen($verifier) < 43 || strlen($verifier) > 128 || preg_match('/^[A-Za-z0-9._~-]+$/D', $verifier) !== 1) {
            return false;
        }

        return hash_equals($challenge, Base64Url::encode(hash('sha256', $verifier, true)));
    }
}

