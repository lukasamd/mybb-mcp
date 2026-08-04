<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Config\Scopes;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;
use MybbMcp\Support\Random;

final class ClientRegistry
{
    public function __construct(
        private readonly MybbDatabase $database,
        private readonly RedirectUriValidator $redirectValidator = new RedirectUriValidator(),
    ) {
    }

    /** @param array<string, mixed> $metadata
     *  @return array<string, mixed>
     */
    public function register(array $metadata): array
    {
        $nameValue = $metadata['client_name'] ?? null;
        if (!is_string($nameValue)) {
            throw new OAuthException('invalid_client_metadata', 'client_name must be a string.');
        }
        $name = trim($nameValue);
        $nameLength = preg_match_all('/./us', $name);
        if ($name === '' || $nameLength === false || $nameLength > 128 || preg_match('/[\x00-\x1F\x7F]/u', $name) === 1) {
            throw new OAuthException('invalid_client_metadata', 'client_name must contain between 1 and 128 characters.');
        }

        $redirectUris = $metadata['redirect_uris'] ?? null;
        if (!is_array($redirectUris) || $redirectUris === [] || count($redirectUris) > 10) {
            throw new OAuthException('invalid_redirect_uri', 'Between 1 and 10 redirect_uris are required.');
        }

        $validatedUris = [];
        foreach ($redirectUris as $redirectUri) {
            if (!is_string($redirectUri) || !$this->redirectValidator->isAllowed($redirectUri)) {
                throw new OAuthException('invalid_redirect_uri', 'A redirect URI is invalid or uses an unsupported scheme.');
            }
            $validatedUris[$redirectUri] = true;
        }

        $tokenAuthMethod = $metadata['token_endpoint_auth_method'] ?? 'none';
        if (!is_string($tokenAuthMethod) || $tokenAuthMethod !== 'none') {
            throw new OAuthException('invalid_client_metadata', 'Only public clients using token_endpoint_auth_method=none are supported.');
        }
        $responseTypes = $metadata['response_types'] ?? ['code'];
        if (!is_array($responseTypes) || array_values($responseTypes) !== ['code']) {
            throw new OAuthException('invalid_client_metadata', 'Only response_type=code is supported.');
        }

        $grantTypesValue = $metadata['grant_types'] ?? ['authorization_code', 'refresh_token'];
        if (!is_array($grantTypesValue)) {
            throw new OAuthException('invalid_client_metadata', 'grant_types must be an array.');
        }
        $grantTypes = array_values($grantTypesValue);
        if ($grantTypes === [] || !in_array('authorization_code', $grantTypes, true)) {
            throw new OAuthException('invalid_client_metadata', 'grant_types must include authorization_code.');
        }
        foreach ($grantTypes as $grantType) {
            if (!is_string($grantType) || !in_array($grantType, ['authorization_code', 'refresh_token'], true)) {
                throw new OAuthException('invalid_client_metadata', 'An unsupported grant type was requested.');
            }
        }
        $grantTypes = array_values(array_unique($grantTypes));

        $scopeValue = $metadata['scope'] ?? implode(' ', Scopes::all());
        if (!is_string($scopeValue)) {
            throw new OAuthException('invalid_client_metadata', 'scope must be a string.');
        }
        $scopes = Scopes::normalize($scopeValue);
        if (!Scopes::isValid($scopeValue)) {
            throw new OAuthException('invalid_client_metadata', 'At least one supported scope is required.');
        }

        $clientId = Random::token(32);
        $now = Clock::now();
        $this->database->insert('oauth_clients', [
            'client_id' => $clientId,
            'client_name' => $name,
            'redirect_uris' => json_encode(array_keys($validatedUris), JSON_THROW_ON_ERROR),
            'requested_scopes' => implode(' ', $scopes),
            'created_at' => $now,
            'last_used_at' => 0,
            'revoked_at' => 0,
        ]);

        return [
            'client_id' => $clientId,
            'client_id_issued_at' => $now,
            'client_name' => $name,
            'redirect_uris' => array_keys($validatedUris),
            'token_endpoint_auth_method' => 'none',
            'grant_types' => $grantTypes,
            'response_types' => ['code'],
            'scope' => implode(' ', $scopes),
        ];
    }

    /** @return array<string, mixed>|null */
    public function find(string $clientId): ?array
    {
        $query = $this->database->select('mcp_oauth_clients', '*', "client_id='".$this->database->escape($clientId)."' AND revoked_at=0", ['limit' => 1]);

        return $this->database->fetchOne($query);
    }

    /** @param array<string, mixed> $client */
    public function allowsRedirect(array $client, string $redirectUri): bool
    {
        $uris = json_decode((string) $client['redirect_uris'], true);

        return is_array($uris) && in_array($redirectUri, $uris, true);
    }
}
