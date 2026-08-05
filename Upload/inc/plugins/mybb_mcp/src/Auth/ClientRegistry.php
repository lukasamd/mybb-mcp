<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Database\MybbDatabase;
use MybbMcp\Support\Clock;
use MybbMcp\Support\Random;

final class ClientRegistry
{
    private readonly CimdClientResolver $cimd;

    public function __construct(
        private readonly MybbDatabase $database,
        private readonly ClientMetadataValidator $metadataValidator = new ClientMetadataValidator(),
        ?CimdClientResolver $cimd = null,
    ) {
        $this->cimd = $cimd ?? CimdClientResolver::fromDatabase($database);
    }

    /** @param array<string, mixed> $metadata
     *  @return array<string, mixed>
     */
    public function register(array $metadata): array
    {
        $validated = $this->metadataValidator->validate($metadata);

        $clientId = Random::token(32);
        $now = Clock::now();
        $this->database->insert('oauth_clients', [
            'client_id' => $clientId,
            'client_name' => $validated->name,
            'redirect_uris' => json_encode($validated->redirectUris, JSON_THROW_ON_ERROR),
            'requested_scopes' => implode(' ', $validated->scopes),
            'created_at' => $now,
            'last_used_at' => 0,
            'revoked_at' => 0,
        ]);

        return [
            'client_id' => $clientId,
            'client_id_issued_at' => $now,
            'client_name' => $validated->name,
            'redirect_uris' => $validated->redirectUris,
            'token_endpoint_auth_method' => 'none',
            'grant_types' => $validated->grantTypes,
            'response_types' => ['code'],
            'scope' => implode(' ', $validated->scopes),
        ];
    }

    public function resolveForAuthorization(string $protocolId, string $rateLimitIdentity): ?ResolvedClient
    {
        if (CimdClientResolver::isInternalKey($protocolId)) {
            return null;
        }
        if ($this->hasHttpsScheme($protocolId)) {
            return $this->cimd->resolveForAuthorization($protocolId, $rateLimitIdentity);
        }

        return $this->dcrClient($protocolId);
    }

    public function resolveProtocolId(string $protocolId): ?ResolvedClient
    {
        if (CimdClientResolver::isInternalKey($protocolId)) {
            return null;
        }
        if ($this->hasHttpsScheme($protocolId)) {
            return $this->cimd->resolveStoredProtocolId($protocolId);
        }

        return $this->dcrClient($protocolId);
    }

    public function findByInternalKey(string $clientKey): ?ResolvedClient
    {
        if (CimdClientResolver::isInternalKey($clientKey)) {
            return $this->cimd->findByInternalKey($clientKey);
        }

        return $this->dcrClient($clientKey);
    }

    private function dcrClient(string $clientId): ?ResolvedClient
    {
        $query = $this->database->select('mcp_oauth_clients', '*', "client_id='".$this->database->escape($clientId)."' AND revoked_at=0", ['limit' => 1]);
        $client = $this->database->fetchOne($query);
        if ($client === null) {
            return null;
        }
        $uris = json_decode((string) $client['redirect_uris'], true);
        if (!is_array($uris)) {
            return null;
        }
        $redirectUris = array_values(array_filter($uris, 'is_string'));
        $scopes = \MybbMcp\Config\Scopes::normalize((string) $client['requested_scopes']);

        return new ResolvedClient($clientId, $clientId, (string) $client['client_name'], $redirectUris, $scopes, false);
    }

    private function hasHttpsScheme(string $value): bool
    {
        $parts = parse_url($value);

        return is_array($parts) && strtolower((string) ($parts['scheme'] ?? '')) === 'https';
    }
}
