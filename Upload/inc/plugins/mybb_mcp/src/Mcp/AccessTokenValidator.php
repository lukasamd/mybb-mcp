<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Mcp\Server\Transport\Http\OAuth\AuthorizationResult;
use Mcp\Server\Transport\Http\OAuth\AuthorizationTokenValidatorInterface;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthService;

final class AccessTokenValidator implements AuthorizationTokenValidatorInterface
{
    /** @var array<string, mixed>|null */
    private ?array $token = null;
    private ?string $validatedRawToken = null;

    /** @param array<string, mixed>|null $prevalidatedToken */
    public function __construct(
        private readonly OAuthService $oauth,
        ?array $prevalidatedToken = null,
        ?string $prevalidatedRawToken = null,
    ) {
        $this->token = $prevalidatedToken;
        $this->validatedRawToken = $prevalidatedRawToken;
    }

    public function validate(string $accessToken): AuthorizationResult
    {
        if ($this->token !== null && $this->validatedRawToken !== null && hash_equals($this->validatedRawToken, $accessToken)) {
            return $this->allowResult($this->token);
        }

        try {
            $this->token = $this->oauth->validateAccessToken($accessToken);
            $this->validatedRawToken = $accessToken;

            return $this->allowResult($this->token);
        } catch (OAuthException $exception) {
            return AuthorizationResult::unauthorized('invalid_token', $exception->getMessage());
        }
    }

    /** @return array<string, mixed>|null */
    public function token(): ?array
    {
        return $this->token;
    }

    /** @param array<string, mixed> $token */
    private function allowResult(array $token): AuthorizationResult
    {
        return AuthorizationResult::allow([
            'oauth.user_id' => (int) $token['uid'],
            'oauth.client_id' => (string) $token['client_id'],
            'oauth.scopes' => preg_split('/\s+/', trim((string) $token['scopes']), -1, PREG_SPLIT_NO_EMPTY) ?: [],
        ]);
    }
}
