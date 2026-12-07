<?php

declare(strict_types=1);

namespace MybbMcp\Mcp;

use Laminas\HttpHandlerRunner\Emitter\SapiEmitter;
use Mcp\Server\Transport\Http\Middleware\AuthorizationMiddleware;
use Mcp\Server\Transport\Http\Middleware\CorsMiddleware;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\Http\Middleware\ProtocolVersionMiddleware;
use Mcp\Server\Transport\Http\OAuth\ProtectedResourceMetadata;
use Mcp\Server\Transport\StreamableHttpTransport;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthMetadata;
use MybbMcp\Auth\OAuthService;
use MybbMcp\Auth\JweKeyException;
use MybbMcp\Auth\UserContext;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\AccessDenied;
use MybbMcp\Runtime\IdentityLoader;
use MybbMcp\Runtime\RateLimiter;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7Server\ServerRequestCreator;

final class Endpoint
{
    private const ALLOWED_METHODS = 'GET, POST, DELETE, OPTIONS';
    private const ALLOWED_HEADERS = 'Accept, Authorization, Content-Type, Last-Event-ID, Mcp-Protocol-Version, Mcp-Session-Id';
    private const EXPOSED_HEADERS = 'Mcp-Session-Id, WWW-Authenticate';

    public function run(bool $public): void
    {
        if (!Settings::enabled() || ($public && !Settings::publicEnabled())) {
            $this->jsonError(503, 'server_disabled', 'The MCP endpoint is disabled.');
        }

        if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) === 'OPTIONS') {
            $this->emitCorsHeaders(true);
            header('Cache-Control: no-store');
            http_response_code(204);
            exit;
        }

        require_once MYBB_ROOT.'inc/functions_search.php';
        $database = MybbDatabase::fromGlobals();
        $oauth = OAuthService::fromGlobals();
        $context = UserContext::guest();
        $owner = 'public';
        $validatedToken = null;
        $rawToken = null;

        if (!$public) {
            $rawToken = $this->bearerToken();
            if ($rawToken === null) {
                $this->unauthorized('A Bearer access token is required.', false);
            }
            try {
                $validatedToken = $oauth->validateAccessToken($rawToken);
            } catch (JweKeyException $exception) {
                error_log('MyBB MCP token encryption is unavailable: '.$exception->getMessage());
                $this->jsonError(503, 'server_unavailable', 'Token encryption is unavailable.');
            } catch (OAuthException $exception) {
                $this->unauthorized($exception->getMessage(), true);
            }
            $scopes = preg_split('/\s+/', trim((string) $validatedToken['scopes']), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $context = new UserContext((int) $validatedToken['uid'], $scopes, (string) $validatedToken['client_id'], (string) $validatedToken['token_hash']);
            $owner = hash('sha256', $context->userId."\0".$context->clientId);
        }

        $validator = new AccessTokenValidator($oauth, $validatedToken, $rawToken);

        try {
            (new IdentityLoader())->load($context->userId);
        } catch (AccessDenied $exception) {
            $this->jsonError(403, 'access_denied', $exception->getMessage());
        }

        $limiter = new RateLimiter($database);
        $bucket = 'request:'.get_ip().':'.$context->userId;
        $limitResult = $limiter->consumeWithRetryAfter($bucket, Settings::requestLimit());
        if (!$limitResult['allowed']) {
            header('Retry-After: '.$limitResult['retry_after']);
            $this->jsonError(429, 'rate_limit_exceeded', 'The request rate limit has been exceeded.');
        }

        $psr17 = new Psr17Factory();
        $creator = new ServerRequestCreator($psr17, $psr17, $psr17, $psr17);
        $request = HttpRequestNormalizer::normalizeHost($creator->fromGlobals());
        $allowedHosts = self::allowedHosts(OAuthMetadata::boardUrl(), Settings::allowedHttpHosts());
        $middleware = [
            new CorsMiddleware(
                allowedOrigins: ['*'],
                allowedMethods: ['GET', 'POST', 'DELETE', 'OPTIONS'],
                exposedHeaders: [StreamableHttpTransport::SESSION_HEADER, 'WWW-Authenticate'],
            ),
            new DnsRebindingProtectionMiddleware($allowedHosts, $psr17, $psr17),
            new ProtocolVersionMiddleware(null, $psr17, $psr17),
        ];
        if (!$public) {
            $metadata = new ProtectedResourceMetadata(
                authorizationServers: [OAuthMetadata::issuer()],
                scopesSupported: \MybbMcp\Config\Scopes::all(),
                resource: OAuthMetadata::resource(),
                resourceName: 'MyBB MCP Server',
                metadataPaths: ['/mcp-oauth.php?action=protected-resource-metadata'],
            );
            $middleware[] = new AuthorizationMiddleware($validator, $metadata, $psr17);
        }

        try {
            $server = (new ServerFactory())->create($context, $owner);
            $transport = new StreamableHttpTransport($request, $psr17, $psr17, middleware: $middleware, maxBodyBytes: 1048576);
            $response = $server->run($transport)
                ->withHeader('Cache-Control', 'no-store')
                ->withHeader('X-Content-Type-Options', 'nosniff');
            (new SapiEmitter())->emit($response);
        } catch (\Throwable $exception) {
            error_log('MyBB MCP endpoint error: '.$exception->getMessage());
            $this->jsonError(500, 'internal_error', 'The MCP request could not be processed.');
        }
    }

    /** @param list<string> $additionalHosts
     *  @return list<string>
     */
    public static function allowedHosts(string $boardUrl, array $additionalHosts = []): array
    {
        $boardHost = strtolower((string) parse_url($boardUrl, PHP_URL_HOST));
        $hosts = $boardHost !== '' ? [$boardHost] : [];
        if (in_array($boardHost, ['localhost', '127.0.0.1', '[::1]', ''], true)) {
            $hosts = array_merge($hosts, ['localhost', '127.0.0.1', '[::1]']);
        }

        return array_values(array_unique(array_filter(array_merge($hosts, $additionalHosts))));
    }

    public static function wwwAuthenticateHeader(string $issuer, bool $includeError): string
    {
        $header = 'Bearer resource_metadata="'.$issuer.'?action=protected-resource-metadata"';
        if ($includeError) {
            $header .= ', error="invalid_token"';
        }

        return $header;
    }

    private function bearerToken(): ?string
    {
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (is_string($header) && preg_match('/^Bearer\s+([^\s]+)$/i', trim($header), $matches)) {
            return $matches[1];
        }

        return null;
    }

    private function unauthorized(string $description, bool $tokenPresented): never
    {
        header('WWW-Authenticate: '.self::wwwAuthenticateHeader(OAuthMetadata::issuer(), $tokenPresented));
        $this->jsonError(401, 'invalid_token', $description);
    }

    private function jsonError(int $status, string $error, string $description): never
    {
        $this->emitCorsHeaders(false);
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        echo json_encode(['error' => $error, 'error_description' => $description], JSON_UNESCAPED_SLASHES);
        exit;
    }

    private function emitCorsHeaders(bool $preflight): void
    {
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Expose-Headers: '.self::EXPOSED_HEADERS);
        if ($preflight) {
            header('Access-Control-Allow-Methods: '.self::ALLOWED_METHODS);
            header('Access-Control-Allow-Headers: '.self::ALLOWED_HEADERS);
            header('Access-Control-Max-Age: 600');
        }
    }
}
