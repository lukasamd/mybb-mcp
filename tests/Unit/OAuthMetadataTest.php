<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Auth\OAuthMetadata;
use PHPUnit\Framework\TestCase;

final class OAuthMetadataTest extends TestCase
{
    public function testAdvertisesCimdWithoutRemovingDcrFallback(): void
    {
        $GLOBALS['mybb'] = (object) ['settings' => [
            'bburl' => 'https://forum.example',
            'mybb_mcp_cimd_enabled' => '1',
        ]];

        $metadata = OAuthMetadata::authorizationServer();

        self::assertTrue($metadata['client_id_metadata_document_supported']);
        self::assertSame('https://forum.example/mcp-oauth.php?action=register', $metadata['registration_endpoint']);
    }

    public function testDoesNotAdvertiseCimdWhenDisabled(): void
    {
        $GLOBALS['mybb'] = (object) ['settings' => [
            'bburl' => 'https://forum.example',
            'mybb_mcp_cimd_enabled' => '0',
        ]];

        self::assertArrayNotHasKey('client_id_metadata_document_supported', OAuthMetadata::authorizationServer());
    }
}
