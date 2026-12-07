# MyBB MCP Server

A MyBB 1.8.40 plugin that exposes forum and private-message features through the Model Context Protocol (MCP). It provides a guest-only public endpoint and an authenticated endpoint backed by OAuth 2.1-style Authorization Code flow with PKCE S256.

Created by [Lukasz Tkacz](https://tkacz.pro).

## Requirements

- MyBB 1.8.40
- PHP 8.1 or newer
- PHP mbstring and OpenSSL extensions (with AES-256-GCM support)
- PHP cURL extension backed by libcurl 7.61.0 or newer
- MySQL/MariaDB, PostgreSQL, or SQLite supported by MyBB
- HTTPS in production

The release ZIP contains all runtime dependencies. Composer is only needed when developing or building a release.

## Installation

1. Back up the forum database and files.
2. Copy the contents of the release `Upload/` directory over the MyBB installation.
3. In ACP, open **Configuration → Plugins** and install/activate **MyBB MCP Server**.
4. Open **Configuration → MyBB MCP Server → Server settings**.
5. Select allowed user groups, review every tool toggle, then enable the server. Enable the public endpoint only if guest access is intended.
6. Confirm that `https://forum.example/mcp.php` and `mcp-oauth.php` are reachable through the same canonical HTTPS origin as the configured MyBB Board URL.

Installation creates a persistent JWE keyring in `inc/mybb_mcp-secrets/`. The directory contains Apache (`.htaccess`) and IIS (`web.config`) access-denial rules and the keyring itself is a guarded PHP file; keep the whole directory outside backups published through the web. On Nginx (where `.htaccess` is ignored), block the directory explicitly:

```nginx
location ^~ /inc/mybb_mcp-secrets/ {
    deny all;
    return 404;
}
```

For stricter separation, define an absolute directory outside the document root in `inc/config.php` before installing or activating the plugin:

```php
define('MYBB_MCP_KEY_DIRECTORY', '/srv/mybb-secrets/mybb-mcp');
```

The PHP process must be able to create or write that directory. Back up the generated `jwe-keyring.php` securely together with the database. Never copy a keyring between unrelated forums.

When a trusted reverse proxy such as Cloudflare presents a different `Host` header to PHP, add that exact hostname under **Additional HTTP hosts**. Enter hostnames only, separated by commas; do not include schemes or paths.

Client ID Metadata Documents (CIMD) are enabled by default. Leave **Allowed CIMD hosts** empty to accept documents from every public HTTPS host, or enter an exact comma-separated host allowlist. The forum server must be able to resolve those names and make outbound HTTPS requests. Private, loopback, link-local, special-use, and mixed public/private DNS answers are rejected; redirects are not followed.

Do not expose `mcp.php` through a different public hostname. OAuth tokens are bound to the exact resource URL derived from the MyBB Board URL.

For an upgrade, copy the new `Upload/` contents over the existing files, then deactivate and activate the plugin once. Do not uninstall it: activation runs the idempotent migration and preserves settings, clients and grants. Upgrading from 1.x to 2.0.0 creates the JWE keyring and revokes all existing access and refresh token families, so clients must authorize again.

## Endpoints

- `mcp.php` — authenticated Streamable HTTP MCP endpoint
- `mcp-public.php` — guest-only Streamable HTTP endpoint
- `mcp-oauth.php?action=authorize` — authorization endpoint
- `mcp-oauth.php?action=token` — token endpoint
- `mcp-oauth.php?action=register` — dynamic client registration
- `mcp-oauth.php?action=revoke` — token revocation
- `mcp-oauth.php?action=authorization-server-metadata` — authorization server metadata
- `mcp-oauth.php?action=protected-resource-metadata` — protected resource metadata

Extensionless RFC 8414 / RFC 9728 `.well-known` discovery files are included under `Upload/.well-known/`. Because web servers may issue a `301` trailing-slash redirect on directories, configure a direct rewrite if your OAuth client rejects redirects (and if MyBB lives in a subdirectory such as `/forum/`, place the rewrite at the domain root per RFC 9728):

```nginx
location = /.well-known/oauth-authorization-server {
    rewrite ^ /mcp-oauth.php?action=authorization-server-metadata last;
}
location = /.well-known/oauth-protected-resource {
    rewrite ^ /mcp-oauth.php?action=protected-resource-metadata last;
}
location = /.well-known/oauth-protected-resource/mcp.php {
    rewrite ^ /mcp-oauth.php?action=protected-resource-metadata last;
}
```

OAuth clients are public clients: no client secret is issued. Authorization Code requests require PKCE S256 and a registered redirect URI (exact match for HTTPS and fixed-port loopback URIs, plus RFC 8252 ephemeral port matching for `http://127.0.0.1` / `http://[::1]` native loopback URIs registered without a port). Only HTTPS redirect URIs are accepted, except loopback HTTP addresses for native clients. Access and refresh tokens use compact JWE with `dir` and `A256GCM`, separate keys and authenticated issuer, audience, client, grant, family, scope and lifetime claims. The database stores only SHA-256 digests of random token identifiers and remains authoritative for revocation and current permissions. Refresh tokens rotate, and reuse revokes the complete token family. JWE tokens remain bearer credentials: anyone who obtains one can use it until it expires or is revoked.

Clients can register through DCR for backward compatibility or use an HTTPS Client ID Metadata Document as defined by `draft-ietf-oauth-client-id-metadata-document-02`. A CIMD client sends the document URL as its `client_id`; the JSON document must repeat that URL exactly and declare a public client using `token_endpoint_auth_method=none`. Metadata responses are limited to 5 KiB, validated before caching, revalidated conditionally via `ETag`/`If-Modified-Since` (`304 Not Modified`) when supported, and never fetched while exchanging or validating a token. Cache lifetimes are bounded to 5 minutes–24 hours (`no-store`/`no-cache` remain immediately stale). A security-relevant metadata change creates a fail-closed revision barrier, invalidates outstanding requests, codes, grants and token families, and only then makes the new metadata active.

## Scopes, tools, resources, and prompts

| Scope | Tools |
|---|---|
| `forum:read` | `list_forums`, `list_threads`, `search_threads`, `get_thread`, `list_posts`, `get_post`, `list_announcements`, `get_board_stats`, `list_thread_prefixes`, `get_user`, `search_users`, `list_user_threads`, `list_user_posts`, `list_recent_threads`, `list_subscribed_threads` |
| `forum:write` | `create_thread`, `create_post`, `edit_post`, `subscribe_thread`, `unsubscribe_thread` |
| `pm:read` | `list_private_message_folders`, `list_private_messages`, `get_private_message` |
| `pm:write` | `send_private_message` |
| `profile:read` | `get_current_user` |
| `mod:read` *(opt-in)* | `list_unapproved_threads`, `list_unapproved_posts` |
| `mod:write` *(opt-in)* | `moderate_thread`, `moderate_post` |
| `offline_access` | permits issuance of rotating refresh tokens |

Moderation tools and scopes (`mod:read`, `mod:write`) are **disabled by default** and only advertised when an administrator explicitly enables at least one moderation tool in ACP.

The server also exposes read-only **MCP Resources** (`mybb://board/stats`, `mybb://forums`, `mybb://me`), **Resource Templates** (`mybb://thread/{thread_id}`, `mybb://post/{post_id}`), and **Prompts** (`summarize_thread`, `draft_reply`, `triage_unread_pms`, `forum_digest`), gated by the same scopes and tool toggles.

All list tools use opaque cursors with exact `limit + 1` pagination and accept at most 50 items. Forum and post content defaults to raw MyCode (`_mycode`), and post/announcement/PM detail tools accept `format="plain_text"` for stripped plain text. `list_posts` supports chronological or reverse-chronological (`direction="desc"`) tail reading and `since` filtering. Read tools and resources never update last-visit, online, read, or PM status. Write and moderation calls require an `idempotency_key` bound to a SHA-256 fingerprint of the request arguments.

`list_threads` defaults to threads with the most recent activity first and can also sort by creation time, subject, reply count, or view count in either direction. `search_threads` can search all accessible searchable forums, or one forum, in titles only or in titles and post bodies (post-body search on `mcp-public.php` is disabled by default via `mybb_mcp_public_body_search`). It respects MyBB's `cansearch`, `unsearchable`, visibility, own-thread, minimum search-word-length, and search flood-time rules across MySQL/MariaDB, PostgreSQL (`ILIKE`), and SQLite.

Password-protected forums and their descendants are never exposed through MCP, even when the connected user has visited them in a browser. Banned user groups (`isbannedgroup = 1`) are always rejected, even when all groups (`-1`) are selected. All other visibility, moderation, own-thread, posting, suspension, edit-time-limit, PM, flood, ignore-list, and quota rules are delegated to or checked against MyBB.

## User and administrator controls

Users can inspect permissions, DCR/CIMD identity details, and revoke authorized applications in **User CP → Connected applications**. Administrators can configure the endpoint, search/audit limits, and every tool, select authorizing primary or additional user groups through MyBB's native group selector, constrain CIMD hosts, inspect runtime & JWE keyring health, perform zero-downtime JWE key rotation and retired-key pruning, purge individual CIMD caches, revoke entire clients or individual user grants, and browse paginated/filtered write & security audit logs in **ACP → Configuration → MyBB MCP Server**.

The `mybb_mcp_cleanup` MyBB task removes expired protocol state, expired/revoked token families, aged audit entries (configurable via **Audit log retention**, default 90 days), old revoked unreferenced DCR clients, and stale, unreferenced CIMD metadata. Revoked CIMD records remain as tombstones and cannot be silently reactivated. Deactivation disables the task and endpoints; uninstalling removes MCP tables, settings, templates, and the task. Neither operation removes or rotates the JWE keyring. If an existing keyring is corrupt, activation and token operations fail closed without replacing it. If it is missing during activation, a new keyring is generated and every active token family is revoked.

## Development

```bash
composer install
composer test
composer analyse
./scripts/build-release.sh
```

The same workflow is available without a host PHP or Composer installation:

```bash
docker compose build dev
docker compose run --rm dev composer install
docker compose run --rm dev composer test
docker compose run --rm dev composer analyse
docker compose run --rm dev composer validate --strict
docker compose run --rm dev ./scripts/build-release.sh
```

The image uses PHP 8.1 by default. To test another supported version, rebuild it with, for example, `PHP_VERSION=8.3 docker compose build dev`. On Linux, set `LOCAL_UID` and `LOCAL_GID` only when they differ from `1000`; the mapped user prevents generated files from becoming root-owned.

The project uses the official PHP MCP SDK pinned to `0.7.1`. See [SECURITY.md](SECURITY.md) before changing authentication, bootstrap behavior, or authorization queries.
