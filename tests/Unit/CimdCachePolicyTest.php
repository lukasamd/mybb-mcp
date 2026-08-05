<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\Cimd\CachePolicy;
use PHPUnit\Framework\TestCase;

final class CimdCachePolicyTest extends TestCase
{
    public function testUsesDefaultAndBoundsExplicitTtls(): void
    {
        $policy = new CachePolicy();

        self::assertSame(4600, $policy->expiresAt([], 1000));
        self::assertSame(1300, $policy->expiresAt(['cache-control' => 'max-age=1'], 1000));
        self::assertSame(87400, $policy->expiresAt(['cache-control' => 'public, s-maxage=999999'], 1000));
        self::assertSame(1600, $policy->expiresAt(['cache-control' => 'max-age=3600, s-maxage=600'], 1000));
        self::assertSame(4600, $policy->expiresAt(['cache-control' => 'foo-max-age=1'], 1000));
        self::assertSame(1300, $policy->expiresAt(['cache-control' => 'max-age=600', 'age' => '500'], 1000));
    }

    public function testNoStoreAndNoCacheAreImmediatelyStale(): void
    {
        $policy = new CachePolicy();

        self::assertSame(1000, $policy->expiresAt(['cache-control' => 'private, no-store'], 1000));
        self::assertSame(1000, $policy->expiresAt(['cache-control' => 'no-cache'], 1000));
    }

    public function testUsesExpiresWhenMaxAgeIsAbsent(): void
    {
        $policy = new CachePolicy();
        $now = 1_700_000_000;

        self::assertSame($now + 1800, $policy->expiresAt(['expires' => gmdate(DATE_RFC7231, $now + 1800)], $now));
    }
}
