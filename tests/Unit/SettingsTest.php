<?php

declare(strict_types=1);

namespace MybbMcp\Tests\Unit;

use MybbMcp\Config\Settings;
use PHPUnit\Framework\TestCase;

final class SettingsTest extends TestCase
{
    public function testAdditionalHttpHostsAreNormalizedAndValidated(): void
    {
        global $mybb;

        $mybb = (object) ['settings' => [
            'mybb_mcp_allowed_http_hosts' => ' Forum.SafeGroup.PL, safegroup.pl. invalid/path forum.safegroup.pl ',
        ]];

        self::assertSame(['forum.safegroup.pl', 'safegroup.pl'], Settings::allowedHttpHosts());
    }

    public function testAdditionalUserGroupCanGrantAccess(): void
    {
        global $mybb;

        $mybb = (object) ['settings' => ['mybb_mcp_allowed_groups' => '2,8']];

        self::assertTrue(Settings::userInAllowedGroup(4, '6,8,9'));
        self::assertFalse(Settings::userInAllowedGroup(4, '6,7,9'));
    }

    public function testAllGroupsSelectionAllowsAnyUserGroup(): void
    {
        global $mybb;

        $mybb = (object) ['settings' => ['mybb_mcp_allowed_groups' => '-1']];

        self::assertTrue(Settings::userInAllowedGroup(4, ''));
    }

    public function testCimdDefaultsAreSecureAndUsable(): void
    {
        global $mybb;

        $mybb = (object) ['settings' => []];

        self::assertTrue(Settings::cimdEnabled());
        self::assertSame([], Settings::cimdAllowedHosts());
        self::assertSame(10, Settings::cimdFetchLimit());
    }

    public function testCimdHostsAndFetchLimitAreNormalizedAndBounded(): void
    {
        global $mybb;

        $mybb = (object) ['settings' => [
            'mybb_mcp_cimd_allowed_hosts' => ' CLIENT.EXAMPLE., invalid/path, metadata.example, [2001:db8::1] ',
            'mybb_mcp_cimd_fetch_limit' => '9999',
        ]];

        self::assertSame(['client.example', 'metadata.example', '2001:db8::1'], Settings::cimdAllowedHosts());
        self::assertSame(120, Settings::cimdFetchLimit());
    }
}
