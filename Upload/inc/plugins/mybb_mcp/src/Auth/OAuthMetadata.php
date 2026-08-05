<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Config\Scopes;
use MybbMcp\Config\Settings;

final class OAuthMetadata
{
    public static function boardUrl(): string
    {
        global $mybb;

        return rtrim((string) $mybb->settings['bburl'], '/');
    }

    public static function resource(): string
    {
        return self::boardUrl().'/mcp.php';
    }

    public static function publicResource(): string
    {
        return self::boardUrl().'/mcp-public.php';
    }

    public static function issuer(): string
    {
        return self::boardUrl().'/mcp-oauth.php';
    }

    /** @return array<string, mixed> */
    public static function authorizationServer(): array
    {
        $endpoint = self::issuer();

        $metadata = [
            'issuer' => $endpoint,
            'authorization_endpoint' => $endpoint.'?action=authorize',
            'token_endpoint' => $endpoint.'?action=token',
            'registration_endpoint' => $endpoint.'?action=register',
            'revocation_endpoint' => $endpoint.'?action=revoke',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none'],
            'scopes_supported' => Scopes::all(),
        ];

        if (Settings::cimdEnabled()) {
            $metadata['client_id_metadata_document_supported'] = true;
        }

        return $metadata;
    }

    /** @return array<string, mixed> */
    public static function protectedResource(): array
    {
        return [
            'resource' => self::resource(),
            'resource_name' => 'MyBB MCP Server',
            'authorization_servers' => [self::issuer()],
            'bearer_methods_supported' => ['header'],
            'scopes_supported' => Scopes::all(),
        ];
    }
}
