# AGENTS.md

## Project

MyBB MCP Server is a PHP 8.1+ plugin for MyBB 1.8.40 (`18*`). Version 2.1.0 exposes guest and OAuth-protected Streamable HTTP MCP endpoints (tools, resources, resource templates, and prompts) while preserving native MyBB permissions and write/moderation behavior. Code and comments are English; UI language packs are English and Polish.

Author: [Lukasz Tkacz](https://tkacz.pro).

## Repository map

- `Upload/` — files copied over a MyBB installation; this is the production source.
- `Upload/inc/plugins/mybb_mcp/src/` — typed application code (`Auth`, `Database`, `Mcp`, `Mybb`, `Runtime`, `Web`).
- `tests/Unit/` — fast regression tests; no complete MyBB tree is committed.
- `scripts/build-release.sh` — creates `build/mybb-mcp-<version>.zip` with production Composer dependencies.
- `Dockerfile.dev`, `compose.yaml` — reproducible PHP/Composer development environment (PHP 8.1 by default).
- `README.md`, `SECURITY.md`, `CHANGELOG.md` — operator documentation and release history.

Generated `vendor/`, `build/`, local MyBB copies, IDE files, caches, and secrets must not be committed.

## Architecture and decisions

- `mcp.php`, `mcp-public.php`, `.well-known/*`, and machine-to-machine `mcp-oauth.php` actions (`metadata`, `register`, `token`, `revoke`) bootstrap `inc/init.php` with `NO_ONLINE`, not `global.php`; MCP identity is loaded explicitly to avoid browser-session, online, closed-board HTML, and read-state side effects.
- `mcp-oauth.php?action=authorize` uses the normal MyBB session for login and CSRF-protected consent. OAuth uses public dynamic/CIMD clients, Authorization Code + PKCE S256, redirect URI validation (with RFC 8252 ephemeral port support for loopback IP literals registered without a port), stateful compact JWE tokens (`dir`/`A256GCM`) with zero-downtime keyring rotation, rotating refresh tokens, and family revocation on reuse.
- OAuth clients may use DCR or an HTTPS Client ID Metadata Document. CIMD retrieval uses cURL, public-address DNS validation and pinning, no redirects, bounded responses, conditional `ETag`/`If-Modified-Since` (`304`) revalidation, and bounded cache TTLs; token exchange and validation never fetch remote metadata. Security changes use a persistent fail-closed revision barrier and bind authorization requests/codes to the active metadata hash.
- Authenticated access requires an allowed primary **or additional** MyBB group and explicitly rejects banned groups (`isbannedgroup = 1`). The ACP setting uses native `groupselect` (`-1` means all non-banned groups).
- All forum reads must apply native forum/thread/post visibility, password-tree exclusion, moderation, own-thread, `cansearch`, and `unsearchable` rules.
- Writes and moderation actions must go through MyBB `PostDataHandler`/`PMDataHandler`/`Moderation`/`add_subscribed_thread`/`remove_subscribed_thread`, require a payload-fingerprinted idempotency key, atomic rate limiting, and HMAC-IP audit logging. Do not write forum or PM rows directly.
- `list_threads` uses allowlisted stable keyset ordering and exact `limit + 1` pagination. `search_threads` supports titles or titles plus post bodies (public body search disabled by default), uses PostgreSQL `ILIKE`, and respects MyBB's minimum search length and `searchfloodtime`.
- Installation/activation is idempotent. Schema and index handling supports MySQL/MariaDB, PostgreSQL, and SQLite. Never hide unexpected migration errors.
- MyBB 1.8 database drivers lack a common typed interface; dynamic access is isolated in `MybbDatabase::driver()`. Do not spread `mixed` into domain code.
- Cloudflare/reverse-proxy host exceptions are explicit through `mybb_mcp_allowed_http_hosts`; never trust arbitrary forwarded hosts.

## Engineering rules

- Use `declare(strict_types=1);`, explicit parameter/return types, final classes where extension is not intended, and narrow PHPDoc array shapes at legacy boundaries.
- Treat every MCP/OAuth value as untrusted. Allowlist identifiers, sort fields, modes, scopes, hosts, and redirect schemes; cast numeric IDs before SQL and escape all strings.
- Preserve MyBB semantics: permissions, moderation visibility, bans, suspension, quotas, flood control, subscriptions, and PM ownership.
- Read tools must not mark threads/posts/PMs as read or mutate visit state.
- Never log tokens, authorization codes, PKCE verifiers, message bodies, idempotency keys, or raw IP addresses.
- Keep changes compatible with PHP 8.1 and avoid dependencies not declared in `composer.json`.
- Update `CHANGELOG.md`, README behavior, plugin version, MCP server version, and release script version together for releases.

## Validation

Run before handing off:

```bash
composer install
composer lint
composer test
composer analyse
composer validate --strict
composer audit --locked --no-interaction
```

For a release, run `./scripts/build-release.sh`, test the ZIP with `unzip -t`, and publish its SHA-256. CI tests PHP 8.1–8.4 and runs level-8 PHPStan, Composer validation, and the dependency audit.

Without host PHP/Composer, use `docker compose run --rm dev composer <command>` after `docker compose build dev` and `docker compose run --rm dev composer install`. Set `PHP_VERSION` while building to test another PHP version; use `LOCAL_UID`/`LOCAL_GID` on Linux when the host IDs are not `1000`.

## Deployment

Copy the release `Upload/` contents over MyBB, then deactivate and activate the plugin once to run migrations. Do not uninstall during an upgrade because uninstall removes MCP tables, grants, clients, tokens, settings, templates, and tasks.
