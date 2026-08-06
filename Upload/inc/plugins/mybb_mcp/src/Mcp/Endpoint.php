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
    public function run(bool $public): void
    {
        if (!Settings::enabled() || ($public && !Settings::publicEnabled())) {
            $this->jsonError(503, 'server_disabled', 'The MCP endpoint is disabled.');
        }

        require_once MYBB_ROOT.'inc/functions_search.php';
        $database = MybbDatabase::fromGlobals();
        $oauth = OAuthService::fromGlobals();
        $validator = new AccessTokenValidator($oauth);
        $context = UserContext::guest();
        $owner = 'public';

        if (!$public) {
            $rawToken = $this->bearerToken();
            if ($rawToken === null) {
                $this->unauthorized('A Bearer access token is required.');
            }
            try {
                $token = $oauth->validateAccessToken($rawToken);
            } catch (JweKeyException $exception) {
                error_log('MyBB MCP token encryption is unavailable: '.$exception->getMessage());
                $this->jsonError(503, 'server_unavailable', 'Token encryption is unavailable.');
            } catch (OAuthException $exception) {
                $this->unauthorized($exception->getMessage());
            }
            $scopes = preg_split('/\s+/', trim((string) $token['scopes']), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $context = new UserContext((int) $token['uid'], $scopes, (string) $token['client_id'], (string) $token['token_hash']);
            $owner = hash('sha256', $context->userId."\0".$context->clientId);
        }

        try {
            (new IdentityLoader())->load($context->userId);
        } catch (AccessDenied $exception) {
            $this->jsonError(403, 'access_denied', $exception->getMessage());
        }

        $limiter = new RateLimiter($database);
        $bucket = 'request:'.get_ip().':'.$context->userId;
        if (!$limiter->consume($bucket, Settings::requestLimit())) {
            header('Retry-After: 60');
            $this->jsonError(429, 'rate_limit_exceeded', 'The request rate limit has been exceeded.');
        }

        $psr17 = new Psr17Factory();
        $creator = new ServerRequestCreator($psr17, $psr17, $psr17, $psr17);
        $request = HttpRequestNormalizer::normalizeHost($creator->fromGlobals());
        $boardHost = strtolower((string) parse_url(OAuthMetadata::boardUrl(), PHP_URL_HOST));
        $allowedHosts = array_values(array_unique(array_filter(array_merge(
            [$boardHost, 'localhost', '127.0.0.1', '[::1]'],
            Settings::allowedHttpHosts(),
        ))));
        $middleware = [
            new CorsMiddleware(['*']),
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

    private function bearerToken(): ?string
    {
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (is_string($header) && preg_match('/^Bearer\s+([^\s]+)$/i', trim($header), $matches)) {
            return $matches[1];
        }

        return null;
    }

    private function unauthorized(string $description): never
    {
        header('WWW-Authenticate: Bearer resource_metadata="'.OAuthMetadata::issuer().'?action=protected-resource-metadata", error="invalid_token"');
        $this->jsonError(401, 'invalid_token', $description);
    }

    private function jsonError(int $status, string $error, string $description): never
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => $error, 'error_description' => $description], JSON_UNESCAPED_SLASHES);
        exit;
    }
}
