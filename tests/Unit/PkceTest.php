<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Pkce;
use MybbMcp\Support\Base64Url;
use PHPUnit\Framework\TestCase;

final class PkceTest extends TestCase
{
    public function testS256Verification(): void
    {
        $verifier = str_repeat('a', 43);
        $challenge = Base64Url::encode(hash('sha256', $verifier, true));
        self::assertTrue(Pkce::validChallenge($challenge));
        self::assertTrue(Pkce::verify($verifier, $challenge));
        self::assertFalse(Pkce::verify(str_repeat('b', 43), $challenge));
        self::assertFalse(Pkce::verify('short', $challenge));
    }
}
