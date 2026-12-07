<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Auth\Cimd\CachePolicy;
use MybbMcp\Auth\Cimd\CimdTransportException;
use MybbMcp\Auth\Cimd\ClientIdentifierUrl;
use MybbMcp\Auth\Cimd\ConditionalDocumentFetcher;
use MybbMcp\Auth\Cimd\CurlDocumentFetcher;
use MybbMcp\Auth\Cimd\DocumentFetchResult;
use MybbMcp\Auth\Cimd\DocumentFetcher;
use MybbMcp\Auth\Cimd\JsonMediaType;
use MybbMcp\Auth\Cimd\NativeDnsResolver;
use MybbMcp\Auth\Cimd\PublicIpPolicy;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\AuditLogger;
use MybbMcp\Runtime\RateLimiter;
use MybbMcp\Support\Clock;

final class CimdClientResolver
{
    private const CLIENT_KEY_PREFIX = 'cimd_';

    public function __construct(
        private readonly MybbDatabase $database,
        private readonly DocumentFetcher $fetcher,
        private readonly RateLimiter $rateLimiter,
        private readonly ClientMetadataValidator $metadataValidator = new ClientMetadataValidator(),
        private readonly CachePolicy $cachePolicy = new CachePolicy(),
    ) {
    }

    public static function fromDatabase(MybbDatabase $database): self
    {
        return new self(
            $database,
            new CurlDocumentFetcher(new NativeDnsResolver(), new PublicIpPolicy()),
            new RateLimiter($database),
        );
    }

    public static function isInternalKey(string $value): bool
    {
        return preg_match('/^cimd_[a-f0-9]{64}$/D', $value) === 1;
    }

    public static function keyFor(string $clientIdentifierUrl): string
    {
        return self::CLIENT_KEY_PREFIX.hash('sha256', $clientIdentifierUrl);
    }

    public function resolveForAuthorization(string $protocolId, string $rateLimitIdentity): ?ResolvedClient
    {
        if (!Settings::cimdEnabled() || self::isInternalKey($protocolId)) {
            return null;
        }

        try {
            $url = ClientIdentifierUrl::fromString($protocolId);
        } catch (CimdTransportException) {
            return null;
        }
        if (!$this->hostAllowed($url->host())) {
            return null;
        }

        $key = self::keyFor($protocolId);
        $cached = $this->cimdRow($key);
        if ($cached !== null && !hash_equals((string) $cached['client_id_url'], $protocolId)) {
            return null;
        }
        $mirror = $this->clientRow($key, false);
        if ($mirror !== null && (int) $mirror['revoked_at'] !== 0) {
            return null;
        }
        if ($cached !== null && (int) $cached['expires_at'] > Clock::now()) {
            $resolved = $this->resolvedFromRows($cached, $mirror);
            if ($resolved !== null) {
                $this->database->update('oauth_cimd_clients', ['last_used_at' => Clock::now()], "client_key='".$this->database->escape($key)."'");
                return $resolved;
            }
        }

        if (!$this->rateLimiter->consume('oauth-cimd-fetch:'.$rateLimitIdentity, Settings::cimdFetchLimit(), 60)) {
            throw new OAuthException('invalid_request', 'Too many client metadata requests.', 429);
        }

        $canRevalidate = $cached !== null
            && $mirror !== null
            && (int) $mirror['revoked_at'] === 0
            && (string) ($cached['pending_metadata_hash'] ?? '') === '';
        $cachedEtag = $canRevalidate ? trim((string) ($cached['etag'] ?? '')) : '';
        $cachedLastModified = $canRevalidate ? trim((string) ($cached['last_modified'] ?? '')) : '';

        try {
            $result = ($canRevalidate && $this->fetcher instanceof ConditionalDocumentFetcher && ($cachedEtag !== '' || $cachedLastModified !== ''))
                ? $this->fetcher->fetchConditional($url, $cachedEtag !== '' ? $cachedEtag : null, $cachedLastModified !== '' ? $cachedLastModified : null)
                : $this->fetcher->fetch($url);
            if ($result->status === 304 && $canRevalidate) {
                $now = Clock::now();
                $expiresAt = $this->cachePolicy->expiresAt($result->headers, $now);
                $newEtag = self::boundedHeader($result->headers['etag'] ?? $cachedEtag, 255);
                $newLastModified = self::boundedHeader($result->headers['last-modified'] ?? $cachedLastModified, 128);
                $this->database->update('oauth_cimd_clients', [
                    'etag' => $newEtag,
                    'last_modified' => $newLastModified,
                    'fetched_at' => $now,
                    'expires_at' => $expiresAt,
                    'last_used_at' => $now,
                ], "client_key='".$this->database->escape($key)."' AND client_id_url='".$this->database->escape($protocolId)."' AND pending_metadata_hash=''");

                return $this->currentResolvedClient($key);
            }
            $metadata = $this->decodeAndValidate($result, $protocolId, $url->host());
        } catch (CimdTransportException | \JsonException $exception) {
            error_log('MyBB MCP CIMD fetch rejected for host '.$url->host().': '.$this->safeReason($exception));
            throw new OAuthException('invalid_request', 'The OAuth client metadata could not be verified.');
        }

        $normalized = $this->normalizedMetadata($metadata);
        $metadataJson = json_encode($normalized, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $metadataHash = $this->securityMetadataHash($normalized);
        $now = Clock::now();
        $expiresAt = $this->cachePolicy->expiresAt($result->headers, $now);
        $etag = self::boundedHeader($result->headers['etag'] ?? '', 255);
        $lastModified = self::boundedHeader($result->headers['last-modified'] ?? '', 128);

        if ($cached === null) {
            $this->database->insertIgnore('oauth_cimd_clients', [
                'client_key' => $key,
                'client_id_url' => $protocolId,
                'metadata_json' => $metadataJson,
                'metadata_hash' => $metadataHash,
                'pending_metadata_hash' => '',
                'etag' => $etag,
                'last_modified' => $lastModified,
                'fetched_at' => $now,
                'expires_at' => $expiresAt,
                'last_used_at' => $now,
                'created_at' => $now,
            ]);
            $cached = $this->cimdRow($key);
            if ($cached === null || !hash_equals((string) $cached['client_id_url'], $protocolId)) {
                return null;
            }
        }

        if ($mirror === null) {
            $this->database->insertIgnore('oauth_clients', [
                'client_id' => $key,
                'client_name' => $metadata->name,
                'redirect_uris' => json_encode($metadata->redirectUris, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
                'requested_scopes' => implode(' ', $metadata->scopes),
                'created_at' => $now,
                'last_used_at' => 0,
                'revoked_at' => 0,
            ]);
        }
        $mirror = $this->clientRow($key, false);
        if ($mirror === null || (int) $mirror['revoked_at'] !== 0) {
            return null;
        }

        $activeRevision = (string) $cached['metadata_hash'];
        $pendingRevision = (string) ($cached['pending_metadata_hash'] ?? '');
        $securityChanged = !hash_equals($activeRevision, $metadataHash);
        $escapedKey = $this->database->escape($key);
        $escapedProtocolId = $this->database->escape($protocolId);
        if ($securityChanged || $pendingRevision !== '') {
            // Publish a revision barrier before revocation. Authorization work
            // is fail-closed while pending_metadata_hash is set. A competing
            // worker may replace this barrier, so the final publication uses
            // compare-and-swap conditions and can never overwrite its result.
            $this->database->update('oauth_cimd_clients', [
                'pending_metadata_hash' => $metadataHash,
            ], "client_key='".$escapedKey."' AND client_id_url='".$escapedProtocolId."' AND metadata_hash='".$this->database->escape($activeRevision)."'");
            $barrier = $this->cimdRow($key);
            if ($barrier === null || !hash_equals((string) $barrier['metadata_hash'], $activeRevision)
                || !hash_equals((string) $barrier['pending_metadata_hash'], $metadataHash)) {
                return $this->currentResolvedClient($key);
            }
            $this->invalidateClientState($key, $activeRevision, $now);
            $this->database->update('oauth_cimd_clients', [
                'metadata_json' => $metadataJson,
                'metadata_hash' => $metadataHash,
                'pending_metadata_hash' => '',
                'etag' => $etag,
                'last_modified' => $lastModified,
                'fetched_at' => $now,
                'expires_at' => $expiresAt,
                'last_used_at' => $now,
            ], "client_key='".$escapedKey."' AND client_id_url='".$escapedProtocolId."' AND metadata_hash='".$this->database->escape($activeRevision)."' AND pending_metadata_hash='".$this->database->escape($metadataHash)."'");
        } else {
            $this->database->update('oauth_cimd_clients', [
                'metadata_json' => $metadataJson,
                'etag' => $etag,
                'last_modified' => $lastModified,
                'fetched_at' => $now,
                'expires_at' => $expiresAt,
                'last_used_at' => $now,
            ], "client_key='".$escapedKey."' AND client_id_url='".$escapedProtocolId."' AND metadata_hash='".$this->database->escape($activeRevision)."' AND pending_metadata_hash=''");
        }

        $published = $this->cimdRow($key);
        if ($published === null || (string) ($published['pending_metadata_hash'] ?? '') !== ''
            || !hash_equals((string) $published['metadata_hash'], $metadataHash)) {
            return $this->currentResolvedClient($key);
        }
        $this->database->update('oauth_clients', [
            'client_name' => $metadata->name,
            'redirect_uris' => json_encode($metadata->redirectUris, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            'requested_scopes' => implode(' ', $metadata->scopes),
        ], "client_id='".$escapedKey."' AND revoked_at=0");

        return $this->currentResolvedClient($key);
    }

    public function resolveStoredProtocolId(string $protocolId): ?ResolvedClient
    {
        if (self::isInternalKey($protocolId)) {
            return null;
        }
        try {
            ClientIdentifierUrl::fromString($protocolId);
        } catch (CimdTransportException) {
            return null;
        }

        $key = self::keyFor($protocolId);
        $cached = $this->cimdRow($key);
        if ($cached === null || !hash_equals((string) $cached['client_id_url'], $protocolId)) {
            return null;
        }

        return $this->resolvedFromRows($cached, $this->clientRow($key, true));
    }

    public function findByInternalKey(string $key): ?ResolvedClient
    {
        if (!self::isInternalKey($key)) {
            return null;
        }
        $cached = $this->cimdRow($key);

        return $cached === null ? null : $this->resolvedFromRows($cached, $this->clientRow($key, true));
    }

    public function purgeCache(string $key): bool
    {
        if (!self::isInternalKey($key)) {
            return false;
        }

        $this->database->update('oauth_cimd_clients', [
            'expires_at' => 0,
            'etag' => '',
            'last_modified' => '',
        ], "client_key='".$this->database->escape($key)."'");

        return $this->database->affectedRows() > 0;
    }

    /** @return array<string, mixed>|null */
    private function cimdRow(string $key): ?array
    {
        $query = $this->database->select('mcp_oauth_cimd_clients', '*', "client_key='".$this->database->escape($key)."'", ['limit' => 1]);

        return $this->database->fetchOne($query);
    }

    /** @return array<string, mixed>|null */
    private function clientRow(string $key, bool $activeOnly): ?array
    {
        $where = "client_id='".$this->database->escape($key)."'".($activeOnly ? ' AND revoked_at=0' : '');

        return $this->database->fetchOne($this->database->select('mcp_oauth_clients', '*', $where, ['limit' => 1]));
    }

    /** @param array<string, mixed> $cached
     *  @param array<string, mixed>|null $mirror
     */
    private function resolvedFromRows(array $cached, ?array $mirror): ?ResolvedClient
    {
        if ($mirror === null || (int) $mirror['revoked_at'] !== 0 || (string) ($cached['pending_metadata_hash'] ?? '') !== '') {
            return null;
        }
        try {
            $metadata = json_decode((string) $cached['metadata_json'], true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        if (!is_array($metadata)) {
            return null;
        }
        if (!hash_equals((string) $cached['metadata_hash'], $this->securityMetadataHash($metadata))) {
            return null;
        }
        $name = $metadata['client_name'] ?? null;
        $redirects = $metadata['redirect_uris'] ?? null;
        $scopes = $metadata['scopes'] ?? null;
        if (!is_string($name) || $name === '' || !is_array($redirects) || !is_array($scopes)) {
            return null;
        }
        $redirectUris = array_values(array_filter($redirects, 'is_string'));
        $requestedScopes = array_values(array_filter($scopes, 'is_string'));

        return new ResolvedClient(
            (string) $cached['client_key'],
            (string) $cached['client_id_url'],
            $name,
            $redirectUris,
            $requestedScopes,
            true,
            (string) $cached['metadata_hash'],
        );
    }

    private function hostAllowed(string $host): bool
    {
        $allowed = Settings::cimdAllowedHosts();

        return $allowed === [] || in_array(strtolower($host), $allowed, true);
    }

    private function decodeAndValidate(DocumentFetchResult $result, string $protocolId, string $fallbackName): ValidatedClientMetadata
    {
        if ($result->status !== 200 || !JsonMediaType::isAllowed($result->contentType) || strlen($result->body) > 5120) {
            throw new CimdTransportException('invalid_response', 'The client metadata response is invalid.');
        }
        $decoded = json_decode($result->body, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new CimdTransportException('invalid_json', 'Client metadata must be a JSON object.');
        }
        $documentClientId = $decoded['client_id'] ?? null;
        if (!is_string($documentClientId) || !hash_equals($protocolId, $documentClientId)) {
            throw new CimdTransportException('client_id_mismatch', 'The metadata client_id does not match its URL.');
        }
        if ($this->containsPrivateKeyMaterial($decoded['jwks'] ?? null)) {
            throw new CimdTransportException('private_key_material', 'Private key material is not allowed.');
        }

        return $this->metadataValidator->validate($decoded, $fallbackName, ['authorization_code']);
    }

    private function containsPrivateKeyMaterial(mixed $jwks): bool
    {
        if (!is_array($jwks)) {
            return false;
        }
        foreach ($jwks as $key => $value) {
            if (is_string($key) && in_array($key, ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'], true)) {
                return true;
            }
            if (is_array($value) && $this->containsPrivateKeyMaterial($value)) {
                return true;
            }
        }

        return false;
    }

    /** @return array{client_name:string,redirect_uris:list<string>,scopes:list<string>,grant_types:list<string>,response_types:list<string>,token_endpoint_auth_method:string} */
    private function normalizedMetadata(ValidatedClientMetadata $metadata): array
    {
        $redirects = $metadata->redirectUris;
        $scopes = $metadata->scopes;
        $grants = $metadata->grantTypes;
        sort($redirects);
        sort($scopes);
        sort($grants);

        return [
            'client_name' => $metadata->name,
            'redirect_uris' => $redirects,
            'scopes' => $scopes,
            'grant_types' => $grants,
            'response_types' => ['code'],
            'token_endpoint_auth_method' => 'none',
        ];
    }

    /** @param array<string, mixed> $metadata */
    private function securityMetadataHash(array $metadata): string
    {
        unset($metadata['client_name']);

        return hash('sha256', json_encode($metadata, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    private function currentResolvedClient(string $key): ?ResolvedClient
    {
        $cached = $this->cimdRow($key);

        return $cached === null ? null : $this->resolvedFromRows($cached, $this->clientRow($key, true));
    }

    private function invalidateClientState(string $key, string $activeRevision, int $now): void
    {
        $escaped = $this->database->escape($key);
        foreach (array_values(array_unique([$activeRevision, ''])) as $revision) {
            $revisionWhere = "client_id='".$escaped."' AND client_revision='".$this->database->escape($revision)."'";
            $this->database->update('oauth_requests', ['used_at' => $now], $revisionWhere.' AND used_at=0');
            $this->database->update('oauth_codes', ['consumed_at' => $now], $revisionWhere.' AND consumed_at=0');
            $this->database->update('oauth_grants', ['revoked_at' => $now], $revisionWhere.' AND revoked_at=0');
            $this->database->update('oauth_families', ['revoked_at' => $now, 'revoke_reason' => 'metadata_changed'], $revisionWhere.' AND revoked_at=0');
            $this->database->update('oauth_access_tokens', ['revoked_at' => $now], $revisionWhere.' AND revoked_at=0');
            $this->database->update('oauth_refresh_tokens', ['revoked_at' => $now], $revisionWhere.' AND revoked_at=0');
        }
        try {
            if ($this->database->tableExists('audit')) {
                (new AuditLogger($this->database))->logEvent(0, $key, 'oauth_cimd_metadata_changed', 'revoked', ['previous_revision' => substr($activeRevision, 0, 12)]);
            }
        } catch (\Throwable) {
        }
    }

    private static function boundedHeader(string $value, int $maxLength): string
    {
        $trimmed = trim($value);
        if ($trimmed === '' || preg_match('/[\x00-\x1F\x7F]/', $trimmed) === 1) {
            return '';
        }

        return substr($trimmed, 0, $maxLength);
    }

    private function safeReason(\Throwable $exception): string
    {
        return $exception instanceof CimdTransportException ? $exception->reason : 'invalid_json';
    }
}
