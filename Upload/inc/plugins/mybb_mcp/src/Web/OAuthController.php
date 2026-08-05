<?php

declare(strict_types=1);

namespace MybbMcp\Web;

use MybbMcp\Auth\ClientRegistry;
use MybbMcp\Auth\OAuthException;
use MybbMcp\Auth\OAuthMetadata;
use MybbMcp\Auth\OAuthService;
use MybbMcp\Config\Settings;
use MybbMcp\Database\MybbDatabase;
use MybbMcp\Runtime\RateLimiter;

final class OAuthController
{
    public function handle(): void
    {
        global $lang, $mybb;

        $lang->load('mybb_mcp');

        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        $action = (string) $mybb->get_input('action');
        if (in_array($action, ['authorization-server-metadata', 'protected-resource-metadata'], true)) {
            $this->metadata($action);
        }
        if (!Settings::enabled()) {
            $this->json(['error' => 'temporarily_unavailable', 'error_description' => 'The MCP server is disabled.'], 503);
        }

        try {
            match ($action) {
                'register' => $this->register(),
                'authorize' => $this->authorize(),
                'token' => $this->token(),
                'revoke' => $this->revoke(),
                default => $this->json(['error' => 'invalid_request', 'error_description' => 'Unknown OAuth endpoint.'], 404),
            };
        } catch (OAuthException $exception) {
            $this->json($exception->payload(), $exception->status);
        } catch (\JsonException) {
            $this->json(['error' => 'invalid_request', 'error_description' => 'The JSON request is invalid.'], 400);
        } catch (\Throwable $exception) {
            error_log('MyBB MCP OAuth error: '.$exception->getMessage());
            $this->json(['error' => 'server_error', 'error_description' => 'The OAuth request could not be processed.'], 500);
        }
    }

    private function metadata(string $action): never
    {
        $payload = $action === 'authorization-server-metadata' ? OAuthMetadata::authorizationServer() : OAuthMetadata::protectedResource();
        $this->json($payload);
    }

    private function register(): never
    {
        $this->requireMethod('POST');
        $contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
        if ($contentType !== 'application/json') {
            throw new OAuthException('invalid_request', 'Content-Type must be application/json.', 415);
        }
        $length = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
        if ($length > 32768) {
            throw new OAuthException('invalid_request', 'The registration request is too large.', 413);
        }
        $limiter = new RateLimiter(MybbDatabase::fromGlobals());
        if (!$limiter->consume('oauth-register:'.get_ip(), 20, 60)) {
            throw new OAuthException('invalid_request', 'Too many client registration requests.', 429);
        }
        $raw = file_get_contents('php://input', false, null, 0, 32769);
        if (is_string($raw) && strlen($raw) > 32768) {
            throw new OAuthException('invalid_request', 'The registration request is too large.', 413);
        }
        $metadata = json_decode(is_string($raw) ? $raw : '', true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($metadata)) {
            throw new OAuthException('invalid_client_metadata', 'Client metadata must be a JSON object.');
        }
        $client = (new ClientRegistry(MybbDatabase::fromGlobals()))->register($metadata);
        $this->json($client, 201);
    }

    private function authorize(): never
    {
        global $mybb;

        if ($mybb->request_method === 'post') {
            verify_post_check($mybb->get_input('my_post_key'));
            $requestToken = (string) $mybb->get_input('request');
            $approved = $mybb->get_input('decision') === 'approve';
            $location = OAuthService::fromGlobals()->completeAuthorization($requestToken, (int) $mybb->user['uid'], $approved);
            header('Location: '.$location, true, 302);
            exit;
        }

        $requestToken = trim((string) $mybb->get_input('request'));
        $oauth = OAuthService::fromGlobals();
        if ($requestToken === '') {
            /** @var array<string, mixed> $parameters */
            $parameters = $_GET;
            unset($parameters['action'], $parameters['request']);
            $requestToken = $oauth->createPendingRequest($parameters, (string) get_ip());
            header('Location: '.OAuthMetadata::issuer().'?action=authorize&request='.rawurlencode($requestToken), true, 302);
            exit;
        }

        if ((int) $mybb->user['uid'] === 0) {
            $returnUrl = 'mcp-oauth.php?action=authorize&request='.rawurlencode($requestToken);
            header('Location: member.php?action=login&url='.rawurlencode($returnUrl), true, 302);
            exit;
        }

        $request = $oauth->pendingRequest($requestToken);
        $this->consent($requestToken, $request);
    }

    private function token(): never
    {
        $this->requireFormPost();
        $result = OAuthService::fromGlobals()->exchange($_POST);
        $this->json($result);
    }

    private function revoke(): never
    {
        $this->requireFormPost();
        $token = $_POST['token'] ?? '';
        if (!is_string($token)) {
            throw new OAuthException('invalid_request', 'The token parameter must be a string.');
        }
        OAuthService::fromGlobals()->revoke($token);
        http_response_code(200);
        exit;
    }

    /** @param array<string, mixed> $request */
    private function consent(string $requestToken, array $request): never
    {
        global $lang, $mybb;

        $client = htmlspecialchars((string) $request['client_name'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $protocolClientId = (string) ($request['protocol_client_id'] ?? $request['client_id']);
        $clientId = htmlspecialchars($protocolClientId, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $clientHost = parse_url($protocolClientId, PHP_URL_HOST);
        $redirectHost = parse_url((string) $request['redirect_uri'], PHP_URL_HOST);
        $identity = '';
        if (($request['client_type'] ?? 'dcr') === 'cimd') {
            $identity = '<p>'.htmlspecialchars((string) $lang->mybb_mcp_oauth_published_by, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').' <strong>'.htmlspecialchars(is_string($clientHost) ? $clientHost : '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</strong><br><small><code>'.$clientId.'</code></small></p>';
        }
        $redirectNotice = '<p class="destination">'.htmlspecialchars((string) $lang->mybb_mcp_oauth_return_to, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').' <strong>'.htmlspecialchars(is_string($redirectHost) ? $redirectHost : '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</strong>.</p>';
        $token = htmlspecialchars($requestToken, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $postKey = htmlspecialchars((string) $mybb->post_code, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $scopes = '';
        foreach (preg_split('/\s+/', trim((string) $request['scopes']), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $scope) {
            $scopes .= '<li><code>'.htmlspecialchars($scope, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</code></li>';
        }
        header('Content-Type: text/html; charset=utf-8');
        $title = htmlspecialchars((string) $lang->mybb_mcp_oauth_authorize_title, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $htmlLanguage = strtolower((string) $mybb->settings['bblanguage']) === 'polish' ? 'pl' : 'en';
        echo '<!doctype html><html lang="'.$htmlLanguage.'"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'.$title.'</title><style>body{font:16px system-ui,sans-serif;max-width:42rem;margin:4rem auto;padding:0 1rem;color:#222}main{border:1px solid #ccc;border-radius:.6rem;padding:1.5rem}code{overflow-wrap:anywhere}.destination{padding:.75rem;background:#f5f5f5;border-radius:.3rem}button{font:inherit;padding:.65rem 1rem;margin:.3rem}.approve{background:#176b36;color:#fff;border:0;border-radius:.3rem}</style></head><body><main><h1>'.$title.'</h1><p><strong>'.$client.'</strong> '.htmlspecialchars((string) $lang->mybb_mcp_oauth_requests_access, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</p>'.$identity.'<p>'.htmlspecialchars((string) $lang->mybb_mcp_oauth_requested_permissions, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</p><ul>'.$scopes.'</ul>'.$redirectNotice.'<p>'.htmlspecialchars((string) $lang->mybb_mcp_oauth_revoke_later, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</p><form method="post" action="mcp-oauth.php?action=authorize"><input type="hidden" name="my_post_key" value="'.$postKey.'"><input type="hidden" name="request" value="'.$token.'"><button class="approve" name="decision" value="approve">'.htmlspecialchars((string) $lang->mybb_mcp_oauth_authorize, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</button><button name="decision" value="deny">'.htmlspecialchars((string) $lang->mybb_mcp_oauth_deny, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8').'</button></form></main></body></html>';
        exit;
    }

    private function requireFormPost(): void
    {
        $this->requireMethod('POST');
        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 32768) {
            throw new OAuthException('invalid_request', 'The OAuth request is too large.', 413);
        }
        $contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
        if ($contentType !== 'application/x-www-form-urlencoded') {
            throw new OAuthException('invalid_request', 'Content-Type must be application/x-www-form-urlencoded.', 415);
        }
    }

    private function requireMethod(string $method): void
    {
        if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== $method) {
            header('Allow: '.$method);
            throw new OAuthException('invalid_request', 'The HTTP method is not allowed.', 405);
        }
    }

    /** @param array<string, mixed> $payload */
    private function json(array $payload, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        exit;
    }
}
