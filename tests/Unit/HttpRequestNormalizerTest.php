<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Mcp\HttpRequestNormalizer;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;

final class HttpRequestNormalizerTest extends TestCase
{
    public function testDuplicateHostHeaderIsReplacedWithUriAuthority(): void
    {
        $request = new ServerRequest('POST', 'https://forum.safegroup.pl/mcp-public.php');
        $request = $request->withAddedHeader('Host', 'forum.safegroup.pl');

        self::assertSame('forum.safegroup.pl, forum.safegroup.pl', $request->getHeaderLine('Host'));

        $normalized = HttpRequestNormalizer::normalizeHost($request);

        self::assertSame(['forum.safegroup.pl'], $normalized->getHeader('Host'));
    }
}
