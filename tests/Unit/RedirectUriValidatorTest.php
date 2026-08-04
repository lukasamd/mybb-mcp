<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\RedirectUriValidator;
use PHPUnit\Framework\TestCase;

final class RedirectUriValidatorTest extends TestCase
{
    public function testOnlyHttpsAndLoopbackHttpAreAllowed(): void
    {
        $validator = new RedirectUriValidator();
        self::assertTrue($validator->isAllowed('https://client.example/callback'));
        self::assertTrue($validator->isAllowed('http://127.0.0.1:4711/callback'));
        self::assertTrue($validator->isAllowed('http://localhost/callback'));
        self::assertTrue($validator->isAllowed('http://[::1]/callback'));
        self::assertFalse($validator->isAllowed('http://client.example/callback'));
        self::assertFalse($validator->isAllowed('https://user:pass@client.example/callback'));
        self::assertFalse($validator->isAllowed('https://client.example/callback#fragment'));
    }
}
