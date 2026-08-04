<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Config\Scopes;
use PHPUnit\Framework\TestCase;

final class ScopesTest extends TestCase
{
    public function testNormalizationAndStrictValidation(): void
    {
        self::assertSame(['forum:read', 'pm:read'], Scopes::normalize('forum:read pm:read forum:read'));
        self::assertTrue(Scopes::isValid('forum:read offline_access'));
        self::assertFalse(Scopes::isValid('forum:read unknown'));
        self::assertFalse(Scopes::isValid(''));
    }
}
