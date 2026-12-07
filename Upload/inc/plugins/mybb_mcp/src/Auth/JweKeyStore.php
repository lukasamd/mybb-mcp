<?php

declare(strict_types=1);

namespace MybbMcp\Auth;

use MybbMcp\Support\Base64Url;
use MybbMcp\Support\Clock;

final class JweKeyStore
{
    private const FILE_NAME = 'jwe-keyring.php';
    private const MARKER = "__halt_compiler();\n";

    public function __construct(
        private readonly string $directory,
        private readonly bool $writeWebServerGuards = false,
    ) {
        if ($directory === '' || str_contains($directory, "\0")) {
            throw new JweKeyException('The JWE key directory is invalid.');
        }
    }

    public static function fromGlobals(): self
    {
        if (!defined('MYBB_ROOT')) {
            throw new JweKeyException('MYBB_ROOT is unavailable while resolving the JWE keyring.');
        }

        if (defined('MYBB_MCP_KEY_DIRECTORY')) {
            $configured = constant('MYBB_MCP_KEY_DIRECTORY');
            if (!is_string($configured) || !self::absolutePath($configured)) {
                throw new JweKeyException('MYBB_MCP_KEY_DIRECTORY must be an absolute path.');
            }

            return new self(rtrim($configured, '/\\'));
        }

        return new self(rtrim((string) MYBB_ROOT, '/\\').'/inc/mybb_mcp-secrets', true);
    }

    /** Returns true only when a new keyring was created. */
    public function ensure(): bool
    {
        $this->ensureDirectory();
        $lock = @fopen($this->path().'.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new JweKeyException('The JWE keyring lock cannot be acquired.');
        }

        try {
            @chmod($this->path().'.lock', 0600);
            if (is_file($this->path())) {
                $this->load();

                return false;
            }

            $kid = Base64Url::encode(random_bytes(16));
            $ring = new JweKeyRing($kid, [
                $kid => [
                    'created_at' => Clock::now(),
                    'access' => random_bytes(32),
                    'refresh' => random_bytes(32),
                ],
            ]);
            $this->write($ring);

            return true;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function load(): JweKeyRing
    {
        $contents = @file_get_contents($this->path());
        if (!is_string($contents)) {
            throw new JweKeyException('The JWE keyring is missing or unreadable.');
        }
        $position = strpos($contents, self::MARKER);
        if ($position === false) {
            throw new JweKeyException('The JWE keyring guard is invalid.');
        }
        $encoded = trim(substr($contents, $position + strlen(self::MARKER)));
        $json = Base64Url::decode($encoded);
        if ($json === null) {
            throw new JweKeyException('The JWE keyring encoding is invalid.');
        }

        try {
            $data = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            throw new JweKeyException('The JWE keyring JSON is invalid.', 0, $exception);
        }
        if (!is_array($data)) {
            throw new JweKeyException('The JWE keyring payload is invalid.');
        }

        return JweKeyRing::deserialize($data);
    }

    public function path(): string
    {
        return $this->directory.'/'.self::FILE_NAME;
    }

    /**
     * Generates and activates a new key while retaining existing keys for
     * zero-downtime decryption of previously issued tokens.
     */
    public function rotate(): string
    {
        return $this->withLock(function (): string {
            $ring = $this->load();
            $kid = Base64Url::encode(random_bytes(16));
            $rotated = $ring->withRotatedKey($kid, random_bytes(32), random_bytes(32), Clock::now());
            $this->write($rotated);

            return $kid;
        });
    }

    /**
     * Removes retired keys created strictly before the cutoff timestamp.
     * Never removes the active key.
     */
    public function pruneRetired(int $olderThanTimestamp): int
    {
        return $this->withLock(function () use ($olderThanTimestamp): int {
            $ring = $this->load();
            $result = $ring->withoutRetiredKeys($olderThanTimestamp);
            if ($result['pruned'] > 0) {
                $this->write($result['ring']);
            }

            return $result['pruned'];
        });
    }

    /** @return array{exists: bool, valid: bool, path: string, active_kid: ?string, key_count: int, active_created_at: ?int, error: ?string} */
    public function status(): array
    {
        $path = $this->path();
        if (!is_file($path)) {
            return [
                'exists' => false,
                'valid' => false,
                'path' => $path,
                'active_kid' => null,
                'key_count' => 0,
                'active_created_at' => null,
                'error' => 'Keyring file is missing.',
            ];
        }

        try {
            $ring = $this->load();
            $meta = $ring->keysMetadata();
            $activeKid = $ring->activeKid();

            return [
                'exists' => true,
                'valid' => true,
                'path' => $path,
                'active_kid' => $activeKid,
                'key_count' => count($meta),
                'active_created_at' => $meta[$activeKid]['created_at'] ?? null,
                'error' => null,
            ];
        } catch (JweKeyException $exception) {
            return [
                'exists' => true,
                'valid' => false,
                'path' => $path,
                'active_kid' => null,
                'key_count' => 0,
                'active_created_at' => null,
                'error' => $exception->getMessage(),
            ];
        }
    }

    /** @template T
     *  @param callable(): T $callback
     *  @return T
     */
    private function withLock(callable $callback): mixed
    {
        $this->ensureDirectory();
        $lock = @fopen($this->path().'.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new JweKeyException('The JWE keyring lock cannot be acquired.');
        }

        try {
            @chmod($this->path().'.lock', 0600);

            return $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function ensureDirectory(): void
    {
        if (is_link($this->directory)) {
            throw new JweKeyException('The JWE key directory must not be a symbolic link.');
        }
        if (!$this->writeWebServerGuards) {
            $mybbRoot = defined('MYBB_ROOT') ? realpath((string) MYBB_ROOT) : false;
            $documentRoot = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])
                ? realpath($_SERVER['DOCUMENT_ROOT'])
                : false;
            if ((is_string($mybbRoot) && self::inside($this->directory, $mybbRoot))
                || (is_string($documentRoot) && self::inside($this->directory, $documentRoot))) {
                throw new JweKeyException('MYBB_MCP_KEY_DIRECTORY must resolve outside the web root.');
            }
        }
        if (!is_dir($this->directory) && !@mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            throw new JweKeyException('The JWE key directory cannot be created.');
        }
        if (!is_writable($this->directory)) {
            throw new JweKeyException('The JWE key directory is not writable.');
        }
        @chmod($this->directory, 0700);

        if (!$this->writeWebServerGuards) {
            $resolved = realpath($this->directory);
            $resolvedMybbRoot = defined('MYBB_ROOT') ? realpath((string) MYBB_ROOT) : false;
            $resolvedDocumentRoot = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])
                ? realpath($_SERVER['DOCUMENT_ROOT'])
                : false;
            if (!is_string($resolved)
                || (is_string($resolvedMybbRoot) && self::inside($resolved, $resolvedMybbRoot))
                || (is_string($resolvedDocumentRoot) && self::inside($resolved, $resolvedDocumentRoot))) {
                throw new JweKeyException('MYBB_MCP_KEY_DIRECTORY must resolve outside the web root.');
            }
        }

        if ($this->writeWebServerGuards) {
            $this->writeGuard('.htaccess', "Require all denied\nDeny from all\n");
            $this->writeGuard('web.config', "<?xml version=\"1.0\" encoding=\"UTF-8\"?><configuration><system.webServer><authorization><remove users=\"*\" roles=\"\" verbs=\"\"/><add accessType=\"Deny\" users=\"*\"/></authorization></system.webServer></configuration>\n");
            $this->writeGuard('index.html', '');
        }
    }

    private function write(JweKeyRing $ring): void
    {
        try {
            $json = json_encode($ring->serialize(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $exception) {
            throw new JweKeyException('The JWE keyring cannot be serialized.', 0, $exception);
        }
        $contents = "<?php\nhttp_response_code(404);\nexit;\n".self::MARKER.Base64Url::encode($json)."\n";
        $temporary = $this->path().'.'.bin2hex(random_bytes(8)).'.tmp';
        $handle = @fopen($temporary, 'xb');
        if ($handle === false) {
            throw new JweKeyException('The temporary JWE keyring cannot be created.');
        }

        try {
            @chmod($temporary, 0600);
            $written = fwrite($handle, $contents);
            if ($written !== strlen($contents) || !fflush($handle)) {
                throw new JweKeyException('The JWE keyring cannot be written completely.');
            }
        } catch (\Throwable $exception) {
            fclose($handle);
            @unlink($temporary);
            throw $exception;
        }
        fclose($handle);

        if (!@rename($temporary, $this->path())) {
            @unlink($temporary);
            throw new JweKeyException('The JWE keyring cannot be installed atomically.');
        }
        @chmod($this->path(), 0600);
        $this->load();
    }

    private function writeGuard(string $name, string $contents): void
    {
        $path = $this->directory.'/'.$name;
        if (is_file($path)) {
            return;
        }
        $handle = @fopen($path, 'xb');
        if ($handle === false) {
            throw new JweKeyException('A JWE key directory web guard cannot be created.');
        }
        try {
            if ($contents !== '' && fwrite($handle, $contents) !== strlen($contents)) {
                throw new JweKeyException('A JWE key directory web guard cannot be written.');
            }
        } catch (\Throwable $exception) {
            fclose($handle);
            @unlink($path);
            throw $exception;
        }
        fclose($handle);
        @chmod($path, 0600);
    }

    private static function absolutePath(string $path): bool
    {
        return str_starts_with($path, '/') || preg_match('/^[A-Za-z]:[\\\\\/]/D', $path) === 1;
    }

    private static function inside(string $path, string $parent): bool
    {
        $path = rtrim(str_replace('\\', '/', $path), '/').'/';
        $parent = rtrim(str_replace('\\', '/', $parent), '/').'/';

        return str_starts_with(PHP_OS_FAMILY === 'Windows' ? strtolower($path) : $path, PHP_OS_FAMILY === 'Windows' ? strtolower($parent) : $parent);
    }
}
