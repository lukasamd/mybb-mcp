<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Mcp\Server\Transport\Http\OAuth\AuthorizationResult;
use Mcp\Server\Transport\Http\OAuth\AuthorizationTokenValidatorInterface;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthService;

final class OpaqueTokenValidator implements AuthorizationTokenValidatorInterface
{
    /** @var array<string, mixed>|null */
    private ?array $token = null;

    public function __construct(private readonly OAuthService $oauth)
    {
    }

    public function validate(string $accessToken): AuthorizationResult
    {
        try {
            $this->token = $this->oauth->validateAccessToken($accessToken);

            return AuthorizationResult::allow([
                'oauth.user_id' => (int) $this->token['uid'],
                'oauth.client_id' => (string) $this->token['client_id'],
                'oauth.scopes' => preg_split('/\s+/', trim((string) $this->token['scopes'])) ?: [],
            ]);
        } catch (OAuthException $exception) {
            return AuthorizationResult::unauthorized('invalid_token', $exception->getMessage());
        }
    }

    /** @return array<string, mixed>|null */
    public function token(): ?array
    {
        return $this->token;
    }
}

