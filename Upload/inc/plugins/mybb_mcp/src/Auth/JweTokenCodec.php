<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use Jose\Component\Core\AlgorithmManager;
use Jose\Component\Core\JWK;
use Jose\Component\Encryption\Algorithm\ContentEncryption\A256GCM;
use Jose\Component\Encryption\Algorithm\KeyEncryption\Dir;
use Jose\Component\Encryption\JWEBuilder;
use Jose\Component\Encryption\JWEDecrypter;
use Jose\Component\Encryption\Serializer\CompactSerializer;
use MybbMcp\Support\Base64Url;

final class JweTokenCodec
{
    public const MAX_TOKEN_BYTES = 4096;
    private readonly \Closure $randomBytes;
    private readonly AlgorithmManager $algorithms;
    private readonly CompactSerializer $serializer;

    /** @param \Closure(int): string|null $randomBytes */
    public function __construct(
        private readonly JweKeyRing $keyRing,
        ?\Closure $randomBytes = null,
    ) {
        $this->randomBytes = $randomBytes ?? static function (int $bytes): string {
            if ($bytes < 1) {
                throw new \InvalidArgumentException('The random byte length must be positive.');
            }

            return random_bytes($bytes);
        };
        $this->algorithms = new AlgorithmManager([new Dir(), new A256GCM()]);
        $this->serializer = new CompactSerializer();
    }

    public static function fromGlobals(): self
    {
        return new self(JweKeyStore::fromGlobals()->load());
    }

    /** @param array<string, string|int> $claims
     *  @return array{token: string, token_hash: string, claims: array<string, string|int>}
     */
    public function issue(string $purpose, array $claims): array
    {
        self::assertPurpose($purpose);
        $identifierBytes = ($this->randomBytes)(32);
        if (strlen($identifierBytes) !== 32) {
            throw new \RuntimeException('The JWE random source returned an invalid token identifier.');
        }
        $jti = Base64Url::encode($identifierBytes);
        $payload = ['v' => 1, 'jti' => $jti] + $claims;
        $kid = $this->keyRing->activeKid();
        $header = [
            'alg' => 'dir',
            'enc' => 'A256GCM',
            'kid' => $kid,
            'typ' => self::typeFor($purpose),
        ];

        try {
            $plaintext = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $exception) {
            throw new \RuntimeException('The JWE token cannot be serialized.', 0, $exception);
        }

        try {
            $jwe = (new JWEBuilder($this->algorithms))
                ->create()
                ->withPayload($plaintext)
                ->withSharedProtectedHeader($header)
                ->addRecipient($this->jwk($this->keyRing->activeKey($purpose), $kid))
                ->build();
            $token = $this->serializer->serialize($jwe, 0);
        } catch (\Throwable $exception) {
            throw new \RuntimeException('JWE encryption failed.', 0, $exception);
        }
        if (strlen($token) > self::MAX_TOKEN_BYTES) {
            throw new \RuntimeException('The generated JWE token is too large.');
        }

        return ['token' => $token, 'token_hash' => hash('sha256', $jti), 'claims' => $payload];
    }

    /** @return array<string, mixed> */
    public function decode(string $token, string $expectedPurpose): array
    {
        self::assertPurpose($expectedPurpose);
        if ($token === '' || strlen($token) > self::MAX_TOKEN_BYTES) {
            throw new InvalidJweToken('The JWE token length is invalid.');
        }
        $segments = explode('.', $token);
        if (count($segments) !== 5 || $segments[1] !== '') {
            throw new InvalidJweToken('The JWE compact serialization is invalid.');
        }
        [$protected, , $ivValue, $ciphertextValue, $tagValue] = $segments;
        $headerJson = Base64Url::decode($protected);
        $iv = Base64Url::decode($ivValue);
        $ciphertext = Base64Url::decode($ciphertextValue);
        $tag = Base64Url::decode($tagValue);
        if ($headerJson === null || $iv === null || $ciphertext === null || $tag === null
            || strlen($iv) !== 12 || strlen($tag) !== 16) {
            throw new InvalidJweToken('The JWE compact serialization contains invalid encoding.');
        }

        try {
            $header = json_decode($headerJson, true, 4, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            throw new InvalidJweToken('The JWE protected header is invalid.', 0, $exception);
        }
        if (!is_array($header) || count($header) !== 4
            || ($header['alg'] ?? null) !== 'dir' || ($header['enc'] ?? null) !== 'A256GCM'
            || ($header['typ'] ?? null) !== self::typeFor($expectedPurpose) || !is_string($header['kid'] ?? null)) {
            throw new InvalidJweToken('The JWE protected header is not allowed.');
        }
        $kid = $header['kid'];
        $key = $this->keyRing->key($kid, $expectedPurpose);
        if ($key === null) {
            throw new InvalidJweToken('The JWE key identifier is unknown.');
        }

        try {
            $jwe = $this->serializer->unserialize($token);
            $decrypter = new JWEDecrypter($this->algorithms, null);
            if (!$decrypter->decryptUsingKey($jwe, $this->jwk($key, $kid), 0) || !is_string($jwe->getPayload())) {
                throw new InvalidJweToken('The JWE authentication tag is invalid.');
            }
            $plaintext = $jwe->getPayload();
        } catch (InvalidJweToken $exception) {
            throw $exception;
        } catch (\Throwable $exception) {
            throw new InvalidJweToken('The JWE token cannot be decrypted.', 0, $exception);
        }
        try {
            $claims = json_decode($plaintext, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            throw new InvalidJweToken('The JWE payload is invalid.', 0, $exception);
        }
        if (!is_array($claims) || ($claims['v'] ?? null) !== 1 || !is_string($claims['jti'] ?? null)
            || strlen($claims['jti']) !== 43 || preg_match('/^[A-Za-z0-9_-]+$/D', $claims['jti']) !== 1) {
            throw new InvalidJweToken('The JWE payload claims are invalid.');
        }

        return $claims;
    }

    /** @param array<string, mixed> $claims */
    public function tokenHash(array $claims): string
    {
        $jti = $claims['jti'] ?? null;
        if (!is_string($jti)) {
            throw new InvalidJweToken('The JWE token identifier is invalid.');
        }

        return hash('sha256', $jti);
    }

    private static function assertPurpose(string $purpose): void
    {
        if (!in_array($purpose, [JweKeyRing::ACCESS, JweKeyRing::REFRESH], true)) {
            throw new \InvalidArgumentException('The JWE token purpose is invalid.');
        }
    }

    private static function typeFor(string $purpose): string
    {
        return $purpose === JweKeyRing::ACCESS ? 'mybb-mcp-at+jwe' : 'mybb-mcp-rt+jwe';
    }

    private function jwk(string $key, string $kid): JWK
    {
        return new JWK([
            'kty' => 'oct',
            'k' => Base64Url::encode($key),
            'kid' => $kid,
            'use' => 'enc',
            'alg' => 'A256GCM',
        ]);
    }
}
