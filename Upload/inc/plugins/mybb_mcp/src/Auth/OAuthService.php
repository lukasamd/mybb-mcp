<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Config\Scopes;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;
use MybbMcp\Support\Random;

final class OAuthService
{
    public function __construct(
        private readonly MybbDatabase $database,
        private readonly ClientRegistry $clients,
    ) {
    }

    public static function fromGlobals(): self
    {
        $database = MybbDatabase::fromGlobals();

        return new self($database, new ClientRegistry($database));
    }

    /** @param array<string, mixed> $parameters */
    public function createPendingRequest(array $parameters, string $rateLimitIdentity): string
    {
        if (self::stringParameter($parameters, 'response_type') !== 'code') {
            throw new OAuthException('unsupported_response_type', 'Only response_type=code is supported.');
        }

        $protocolClientId = self::stringParameter($parameters, 'client_id');
        $client = $this->clients->resolveForAuthorization($protocolClientId, $rateLimitIdentity);
        if ($client === null) {
            throw new OAuthException('invalid_request', 'The OAuth client is invalid.');
        }

        $redirectUri = self::stringParameter($parameters, 'redirect_uri');
        if (!$client->allowsRedirect($redirectUri)) {
            throw new OAuthException('invalid_request', 'The redirect URI is not registered for this client.');
        }

        $resource = self::stringParameter($parameters, 'resource');
        if (!hash_equals(OAuthMetadata::resource(), $resource)) {
            throw new OAuthException('invalid_target', 'The requested resource is invalid.');
        }

        $state = self::stringParameter($parameters, 'state');
        if (strlen($state) > 512) {
            throw new OAuthException('invalid_request', 'The state value is too long.');
        }

        $challenge = self::stringParameter($parameters, 'code_challenge');
        if (self::stringParameter($parameters, 'code_challenge_method') !== 'S256' || !Pkce::validChallenge($challenge)) {
            throw new OAuthException('invalid_request', 'PKCE with code_challenge_method=S256 is required.');
        }

        $scopeValue = self::stringParameter($parameters, 'scope');
        $requestedScopes = Scopes::normalize($scopeValue);
        $clientScopes = $client->requestedScopes;
        if (!Scopes::isValid($scopeValue) || array_diff($requestedScopes, $clientScopes) !== []) {
            throw new OAuthException('invalid_scope', 'The requested scope is invalid for this client.');
        }

        $requestToken = Random::token(32);
        $now = Clock::now();
        $this->database->insert('oauth_requests', [
            'request_hash' => self::hashToken($requestToken),
            'client_id' => $client->key,
            'client_revision' => $client->revision,
            'redirect_uri' => $redirectUri,
            'state_value' => $state,
            'scopes' => self::scopeString($requestedScopes),
            'resource_uri' => $resource,
            'code_challenge' => $challenge,
            'created_at' => $now,
            'expires_at' => $now + 600,
            'used_at' => 0,
        ]);
        if (!$this->currentRevisionMatches($client->key, $client->revision)) {
            $this->database->update('oauth_requests', ['used_at' => $now], "request_hash='".$this->database->escape(self::hashToken($requestToken))."' AND used_at=0");
            throw new OAuthException('invalid_request', 'The client metadata changed during authorization.');
        }

        return $requestToken;
    }

    /** @return array<string, mixed> */
    public function pendingRequest(string $requestToken): array
    {
        $query = $this->database->select(
            'mcp_oauth_requests r',
            'r.*',
            "r.request_hash='".$this->database->escape(self::hashToken($requestToken))."'",
            ['limit' => 1],
        );
        $request = $this->database->fetchOne($query);
        $client = $request === null ? null : $this->clients->findByInternalKey((string) $request['client_id']);
        if ($request === null || $client === null || !$this->revisionMatches($client, (string) $request['client_revision'])
            || (int) $request['used_at'] !== 0 || (int) $request['expires_at'] <= Clock::now()) {
            throw new OAuthException('invalid_request', 'The authorization request is invalid or has expired.');
        }
        $request['client_name'] = $client->name;
        $request['protocol_client_id'] = $client->protocolId;
        $request['client_type'] = $client->cimd ? 'cimd' : 'dcr';

        return $request;
    }

    public function completeAuthorization(string $requestToken, int $userId, bool $approved): string
    {
        if (!$this->userMayAuthorize($userId)) {
            throw new OAuthException('access_denied', 'This account is not allowed to use MCP.', 403);
        }

        $request = $this->pendingRequest($requestToken);
        $hash = self::hashToken($requestToken);
        $now = Clock::now();
        $this->database->update(
            'oauth_requests',
            ['used_at' => $now],
            "request_hash='".$this->database->escape($hash)."' AND used_at=0 AND expires_at>=".$now,
        );
        if ($this->database->affectedRows() !== 1) {
            throw new OAuthException('invalid_request', 'The authorization request has already been used.');
        }
        if (!$this->currentRevisionMatches((string) $request['client_id'], (string) $request['client_revision'])) {
            throw new OAuthException('invalid_request', 'The client metadata changed during authorization.');
        }

        if (!$approved) {
            return self::appendQuery((string) $request['redirect_uri'], [
                'error' => 'access_denied',
                'state' => (string) $request['state_value'],
            ]);
        }

        $grantId = $this->upsertGrant($request, $userId);
        $code = Random::token(32);
        $this->database->insert('oauth_codes', [
            'code_hash' => self::hashToken($code),
            'grant_id' => $grantId,
            'client_id' => (string) $request['client_id'],
            'client_revision' => (string) $request['client_revision'],
            'uid' => $userId,
            'redirect_uri' => (string) $request['redirect_uri'],
            'scopes' => (string) $request['scopes'],
            'resource_uri' => (string) $request['resource_uri'],
            'code_challenge' => (string) $request['code_challenge'],
            'created_at' => $now,
            'expires_at' => $now + 300,
            'consumed_at' => 0,
        ]);
        if (!$this->currentRevisionMatches((string) $request['client_id'], (string) $request['client_revision'])) {
            $this->database->update('oauth_codes', ['consumed_at' => $now], "code_hash='".$this->database->escape(self::hashToken($code))."' AND consumed_at=0");
            $this->revokeGrant($grantId, $userId);
            throw new OAuthException('invalid_request', 'The client metadata changed during authorization.');
        }

        return self::appendQuery((string) $request['redirect_uri'], [
            'code' => $code,
            'state' => (string) $request['state_value'],
        ]);
    }

    /** @param array<string, mixed> $parameters
     *  @return array<string, mixed>
     */
    public function exchange(array $parameters): array
    {
        $grantType = self::stringParameter($parameters, 'grant_type');

        return match ($grantType) {
            'authorization_code' => $this->exchangeCode($parameters),
            'refresh_token' => $this->exchangeRefreshToken($parameters),
            default => throw new OAuthException('unsupported_grant_type', 'The grant type is not supported.'),
        };
    }

    /** @return array<string, mixed> */
    public function validateAccessToken(string $accessToken): array
    {
        if (!str_starts_with($accessToken, 'mcp_at_')) {
            throw new OAuthException('invalid_token', 'The access token is invalid.', 401);
        }

        $token = $this->one('mcp_oauth_access_tokens', 'token_hash', self::hashToken($accessToken));
        $now = Clock::now();
        if ($token === null || (int) $token['revoked_at'] !== 0 || (int) $token['expires_at'] <= $now) {
            throw new OAuthException('invalid_token', 'The access token is invalid or expired.', 401);
        }

        $family = $this->one('mcp_oauth_families', 'family_id', (string) $token['family_id']);
        $grant = $this->one('mcp_oauth_grants', 'grant_id', (string) $token['grant_id']);
        $client = $this->clients->findByInternalKey((string) $token['client_id']);
        if ($family === null || $grant === null || $client === null
            || !$this->revisionMatches($client, (string) $token['client_revision'])
            || !hash_equals((string) $token['client_revision'], (string) $family['client_revision'])
            || !hash_equals((string) $token['client_revision'], (string) $grant['client_revision'])
            || (int) $family['revoked_at'] !== 0 || (int) $family['expires_at'] <= $now
            || (int) $grant['revoked_at'] !== 0 || !$this->userMayAuthorize((int) $token['uid'])
            || !hash_equals(OAuthMetadata::resource(), (string) $token['resource_uri'])) {
            throw new OAuthException('invalid_token', 'The access token is no longer active.', 401);
        }

        $this->database->update('oauth_access_tokens', ['last_used_at' => $now], "token_hash='".$this->database->escape((string) $token['token_hash'])."'");
        $this->database->update('oauth_clients', ['last_used_at' => $now], "client_id='".$this->database->escape((string) $token['client_id'])."'");
        if (CimdClientResolver::isInternalKey((string) $token['client_id'])) {
            $this->database->update('oauth_cimd_clients', ['last_used_at' => $now], "client_key='".$this->database->escape((string) $token['client_id'])."'");
        }

        return $token;
    }

    public function revoke(string $token): void
    {
        $hash = self::hashToken($token);
        $now = Clock::now();
        if (str_starts_with($token, 'mcp_rt_')) {
            $refresh = $this->one('mcp_oauth_refresh_tokens', 'token_hash', $hash);
            if ($refresh !== null) {
                $this->revokeFamily((string) $refresh['family_id'], 'revoked');
            }
            return;
        }

        $this->database->update('oauth_access_tokens', ['revoked_at' => $now], "token_hash='".$this->database->escape($hash)."' AND revoked_at=0");
    }

    public function revokeGrant(string $grantId, int $userId): void
    {
        $grant = $this->one('mcp_oauth_grants', 'grant_id', $grantId);
        if ($grant === null || (int) $grant['uid'] !== $userId) {
            return;
        }

        $now = Clock::now();
        $this->database->update('oauth_grants', ['revoked_at' => $now], "grant_id='".$this->database->escape($grantId)."'");
        $query = $this->database->select('mcp_oauth_families', 'family_id', "grant_id='".$this->database->escape($grantId)."' AND revoked_at=0");
        foreach ($this->database->fetchAll($query) as $family) {
            $this->revokeFamily((string) $family['family_id'], 'grant_revoked');
        }
    }

    public function revokeClient(string $clientId): void
    {
        $now = Clock::now();
        $escaped = $this->database->escape($clientId);
        $this->database->update('oauth_clients', ['revoked_at' => $now], "client_id='".$escaped."'");
        $query = $this->database->select('mcp_oauth_grants', 'grant_id,uid', "client_id='".$escaped."' AND revoked_at=0");
        foreach ($this->database->fetchAll($query) as $grant) {
            $this->revokeGrant((string) $grant['grant_id'], (int) $grant['uid']);
        }
    }

    /** @return list<array<string, mixed>> */
    public function grantsForUser(int $userId): array
    {
        $query = $this->database->select(
            'mcp_oauth_grants g LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_clients c ON (c.client_id=g.client_id) LEFT JOIN '.TABLE_PREFIX.'mcp_oauth_cimd_clients cm ON (cm.client_key=g.client_id)',
            'g.*, c.client_name, cm.client_id_url, cm.fetched_at, cm.expires_at',
            'g.uid='.(int) $userId,
            ['order_by' => 'g.updated_at', 'order_dir' => 'DESC'],
        );

        return $this->database->fetchAll($query);
    }

    /** @param array<string, mixed> $parameters
     *  @return array<string, mixed>
     */
    private function exchangeCode(array $parameters): array
    {
        $protocolClientId = self::stringParameter($parameters, 'client_id');
        $client = $this->clients->resolveProtocolId($protocolClientId);
        if ($client === null) {
            throw new OAuthException('invalid_client', 'The OAuth client is invalid.', 401);
        }

        $code = self::stringParameter($parameters, 'code');
        $record = $this->one('mcp_oauth_codes', 'code_hash', self::hashToken($code));
        $now = Clock::now();
        if ($record === null || (int) $record['consumed_at'] !== 0 || (int) $record['expires_at'] <= $now) {
            throw new OAuthException('invalid_grant', 'The authorization code is invalid or expired.');
        }
        if (!hash_equals((string) $record['client_id'], $client->key)
            || !$this->revisionMatches($client, (string) $record['client_revision'])
            || !hash_equals((string) $record['redirect_uri'], self::stringParameter($parameters, 'redirect_uri'))
            || !hash_equals((string) $record['resource_uri'], self::stringParameter($parameters, 'resource'))
            || !Pkce::verify(self::stringParameter($parameters, 'code_verifier'), (string) $record['code_challenge'])) {
            throw new OAuthException('invalid_grant', 'The authorization code binding is invalid.');
        }

        $this->database->update('oauth_codes', ['consumed_at' => $now], "code_hash='".$this->database->escape((string) $record['code_hash'])."' AND consumed_at=0 AND expires_at>=".$now);
        if ($this->database->affectedRows() !== 1) {
            throw new OAuthException('invalid_grant', 'The authorization code has already been consumed.');
        }

        $familyId = bin2hex(random_bytes(32));
        $this->database->insert('oauth_families', [
            'family_id' => $familyId,
            'grant_id' => (string) $record['grant_id'],
            'client_id' => $client->key,
            'client_revision' => (string) $record['client_revision'],
            'uid' => (int) $record['uid'],
            'resource_uri' => (string) $record['resource_uri'],
            'created_at' => $now,
            'expires_at' => $now + max(Settings::accessTokenTtl(), Settings::refreshTokenTtl()),
            'revoked_at' => 0,
            'revoke_reason' => '',
        ]);

        $tokens = $this->issueTokenSet($record, $familyId);
        if (!$this->currentRevisionMatches($client->key, (string) $record['client_revision'])) {
            $this->revokeFamily($familyId, 'metadata_changed');
            throw new OAuthException('invalid_grant', 'The client metadata changed during token issuance.');
        }

        return $tokens;
    }

    /** @param array<string, mixed> $parameters
     *  @return array<string, mixed>
     */
    private function exchangeRefreshToken(array $parameters): array
    {
        $rawToken = self::stringParameter($parameters, 'refresh_token');
        $record = $this->one('mcp_oauth_refresh_tokens', 'token_hash', self::hashToken($rawToken));
        if ($record === null || !str_starts_with($rawToken, 'mcp_rt_')) {
            throw new OAuthException('invalid_grant', 'The refresh token is invalid.');
        }

        $now = Clock::now();
        if ((int) $record['used_at'] !== 0 || (int) $record['revoked_at'] !== 0) {
            $this->revokeFamily((string) $record['family_id'], 'refresh_reuse');
            throw new OAuthException('invalid_grant', 'Refresh token reuse was detected.');
        }
        $client = $this->clients->resolveProtocolId(self::stringParameter($parameters, 'client_id'));
        if ((int) $record['expires_at'] <= $now
            || $client === null
            || !hash_equals((string) $record['client_id'], $client->key)
            || !$this->revisionMatches($client, (string) $record['client_revision'])
            || !hash_equals((string) $record['resource_uri'], self::stringParameter($parameters, 'resource'))) {
            throw new OAuthException('invalid_grant', 'The refresh token is expired or has an invalid binding.');
        }

        $family = $this->one('mcp_oauth_families', 'family_id', (string) $record['family_id']);
        $grant = $this->one('mcp_oauth_grants', 'grant_id', (string) $record['grant_id']);
        if ($family === null || $grant === null || $this->clients->findByInternalKey((string) $record['client_id']) === null
            || !hash_equals((string) $record['client_revision'], (string) $family['client_revision'])
            || !hash_equals((string) $record['client_revision'], (string) $grant['client_revision'])
            || (int) $family['revoked_at'] !== 0 || (int) $family['expires_at'] <= $now
            || (int) $grant['revoked_at'] !== 0 || !$this->userMayAuthorize((int) $record['uid'])) {
            throw new OAuthException('invalid_grant', 'The authorization grant is no longer active.');
        }

        $this->database->update('oauth_refresh_tokens', ['used_at' => $now], "token_hash='".$this->database->escape((string) $record['token_hash'])."' AND used_at=0 AND revoked_at=0");
        if ($this->database->affectedRows() !== 1) {
            $this->revokeFamily((string) $record['family_id'], 'refresh_reuse');
            throw new OAuthException('invalid_grant', 'Refresh token reuse was detected.');
        }

        $this->database->update('oauth_access_tokens', ['revoked_at' => $now], "family_id='".$this->database->escape((string) $record['family_id'])."' AND revoked_at=0");

        $tokens = $this->issueTokenSet($record, (string) $record['family_id'], (string) $record['token_hash']);
        if (!$this->currentRevisionMatches($client->key, $client->revision)) {
            $this->revokeFamily((string) $record['family_id'], 'metadata_changed');
            throw new OAuthException('invalid_grant', 'The client metadata changed during token issuance.');
        }

        return $tokens;
    }

    /** @param array<string, mixed> $source
     *  @return array<string, mixed>
     */
    private function issueTokenSet(array $source, string $familyId, string $parentHash = ''): array
    {
        $now = Clock::now();
        $accessToken = 'mcp_at_'.Random::token(32);
        $scopes = Scopes::normalize((string) $source['scopes']);
        $this->database->insert('oauth_access_tokens', [
            'token_hash' => self::hashToken($accessToken),
            'family_id' => $familyId,
            'grant_id' => (string) $source['grant_id'],
            'client_id' => (string) $source['client_id'],
            'client_revision' => (string) $source['client_revision'],
            'uid' => (int) $source['uid'],
            'scopes' => self::scopeString($scopes),
            'resource_uri' => (string) $source['resource_uri'],
            'issued_at' => $now,
            'expires_at' => $now + Settings::accessTokenTtl(),
            'revoked_at' => 0,
            'last_used_at' => 0,
        ]);

        $response = [
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'expires_in' => Settings::accessTokenTtl(),
            'scope' => self::scopeString($scopes),
        ];

        if (in_array(Scopes::OFFLINE_ACCESS, $scopes, true)) {
            $refreshToken = 'mcp_rt_'.Random::token(32);
            $this->database->insert('oauth_refresh_tokens', [
                'token_hash' => self::hashToken($refreshToken),
                'family_id' => $familyId,
                'grant_id' => (string) $source['grant_id'],
                'client_id' => (string) $source['client_id'],
                'client_revision' => (string) $source['client_revision'],
                'uid' => (int) $source['uid'],
                'scopes' => self::scopeString($scopes),
                'resource_uri' => (string) $source['resource_uri'],
                'parent_hash' => $parentHash,
                'issued_at' => $now,
                'expires_at' => $now + Settings::refreshTokenTtl(),
                'used_at' => 0,
                'revoked_at' => 0,
            ]);
            $response['refresh_token'] = $refreshToken;
        }

        return $response;
    }

    /** @param array<string, mixed> $request */
    private function upsertGrant(array $request, int $userId): string
    {
        $where = "uid=".$userId." AND client_id='".$this->database->escape((string) $request['client_id'])."' AND client_revision='".$this->database->escape((string) $request['client_revision'])."' AND resource_uri='".$this->database->escape((string) $request['resource_uri'])."' AND revoked_at=0";
        $query = $this->database->select('mcp_oauth_grants', '*', $where, ['limit' => 1]);
        $grant = $this->database->fetchOne($query);
        $now = Clock::now();

        if ($grant !== null) {
            $scopes = array_values(array_unique(array_merge(Scopes::normalize((string) $grant['scopes']), Scopes::normalize((string) $request['scopes']))));
            $this->database->update('oauth_grants', ['scopes' => self::scopeString($scopes), 'updated_at' => $now], "grant_id='".$this->database->escape((string) $grant['grant_id'])."'");

            return (string) $grant['grant_id'];
        }

        $grantId = bin2hex(random_bytes(32));
        $this->database->insert('oauth_grants', [
            'grant_id' => $grantId,
            'client_id' => (string) $request['client_id'],
            'client_revision' => (string) $request['client_revision'],
            'uid' => $userId,
            'scopes' => (string) $request['scopes'],
            'resource_uri' => (string) $request['resource_uri'],
            'created_at' => $now,
            'updated_at' => $now,
            'revoked_at' => 0,
        ]);

        return $grantId;
    }

    private function userMayAuthorize(int $userId): bool
    {
        if ($userId <= 0) {
            return false;
        }

        $query = $this->database->select('users', 'uid,usergroup,additionalgroups', 'uid='.$userId, ['limit' => 1]);
        $user = $this->database->fetchOne($query);
        if ($user === null) {
            return false;
        }

        return Settings::userInAllowedGroup((int) $user['usergroup'], (string) $user['additionalgroups']);
    }

    private function revokeFamily(string $familyId, string $reason): void
    {
        $now = Clock::now();
        $escaped = $this->database->escape($familyId);
        $this->database->update('oauth_families', ['revoked_at' => $now, 'revoke_reason' => $reason], "family_id='".$escaped."' AND revoked_at=0");
        $this->database->update('oauth_access_tokens', ['revoked_at' => $now], "family_id='".$escaped."' AND revoked_at=0");
        $this->database->update('oauth_refresh_tokens', ['revoked_at' => $now], "family_id='".$escaped."' AND revoked_at=0");
    }

    /** @return array<string, mixed>|null */
    private function one(string $table, string $column, string $value): ?array
    {
        $query = $this->database->select($table, '*', $column."='".$this->database->escape($value)."'", ['limit' => 1]);

        return $this->database->fetchOne($query);
    }

    /** @phpstan-impure */
    private function currentRevisionMatches(string $clientKey, string $expected): bool
    {
        $client = $this->clients->findByInternalKey($clientKey);

        return $client !== null && $this->revisionMatches($client, $expected);
    }

    private function revisionMatches(ResolvedClient $client, string $expected): bool
    {
        return !$client->cimd || ($expected !== '' && hash_equals($client->revision, $expected));
    }

    /** @param list<string> $scopes */
    private static function scopeString(array $scopes): string
    {
        $scopes = array_values(array_unique($scopes));
        sort($scopes);

        return implode(' ', $scopes);
    }

    private static function hashToken(string $token): string
    {
        return hash('sha256', $token);
    }

    /** @param array<string, mixed> $parameters */
    private static function stringParameter(array $parameters, string $name): string
    {
        $value = $parameters[$name] ?? '';
        if (!is_string($value)) {
            throw new OAuthException('invalid_request', 'The '.$name.' parameter must be a string.');
        }

        return $value;
    }

    /** @param array<string, string> $parameters */
    private static function appendQuery(string $url, array $parameters): string
    {
        $separator = str_contains($url, '?') ? '&' : '?';

        return $url.$separator.http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
    }
}
