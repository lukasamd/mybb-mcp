<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Config\Scopes;

final class ClientMetadataValidator
{
    public function __construct(private readonly RedirectUriValidator $redirectValidator = new RedirectUriValidator())
    {
    }

    /** @param array<string, mixed> $metadata
     *  @param list<string> $defaultGrantTypes
     */
    public function validate(
        array $metadata,
        string $fallbackName = '',
        array $defaultGrantTypes = ['authorization_code', 'refresh_token'],
    ): ValidatedClientMetadata
    {
        $nameValue = $metadata['client_name'] ?? $fallbackName;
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
        foreach (['client_secret', 'client_secret_expires_at'] as $forbidden) {
            if (array_key_exists($forbidden, $metadata)) {
                throw new OAuthException('invalid_client_metadata', $forbidden.' is not supported.');
            }
        }

        $responseTypesValue = $metadata['response_types'] ?? ['code'];
        if (!is_array($responseTypesValue) || array_values($responseTypesValue) !== ['code']) {
            throw new OAuthException('invalid_client_metadata', 'Only response_type=code is supported.');
        }

        $grantTypesValue = $metadata['grant_types'] ?? $defaultGrantTypes;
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
        /** @var list<string> $grantTypes */
        $grantTypes = array_values(array_unique($grantTypes));

        $refreshEnabled = in_array('refresh_token', $grantTypes, true);
        $scopeValue = $metadata['scope'] ?? implode(' ', Scopes::all($refreshEnabled));
        if (!is_string($scopeValue)) {
            throw new OAuthException('invalid_client_metadata', 'scope must be a string.');
        }
        if (!Scopes::isValid($scopeValue)) {
            throw new OAuthException('invalid_client_metadata', 'At least one supported scope is required.');
        }
        $scopes = Scopes::normalize($scopeValue);
        if (!$refreshEnabled && in_array(Scopes::OFFLINE_ACCESS, $scopes, true)) {
            throw new OAuthException('invalid_client_metadata', 'offline_access requires the refresh_token grant type.');
        }

        return new ValidatedClientMetadata($name, array_keys($validatedUris), $grantTypes, $scopes);
    }
}
