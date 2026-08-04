<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Support\Base64Url;
use PHPUnit\Framework\TestCase;

final class Base64UrlTest extends TestCase
{
    public function testRoundTripAndInvalidInput(): void
    {
        $value = random_bytes(32);
        self::assertSame($value, Base64Url::decode(Base64Url::encode($value)));
        self::assertNull(Base64Url::decode('not valid!'));
        self::assertNull(Base64Url::decode(''));
    }
}
