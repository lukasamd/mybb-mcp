# MyBB MCP Server

A MyBB 1.8.40 plugin that exposes forum and private-message features through the Model Context Protocol (MCP). It provides a guest-only public endpoint and an authenticated endpoint backed by OAuth 2.1-style Authorization Code flow with PKCE S256.

Created by [Lukasz Tkacz](https://tkacz.pro).

## Requirements

- MyBB 1.8.40
- PHP 8.1 or newer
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

When a trusted reverse proxy such as Cloudflare presents a different `Host` header to PHP, add that exact hostname under **Additional HTTP hosts**. Enter hostnames only, separated by commas; do not include schemes or paths.

Do not expose `mcp.php` through a different public hostname. OAuth tokens are bound to the exact resource URL derived from the MyBB Board URL.

For an upgrade, copy the new `Upload/` contents over the existing files, then deactivate and activate the plugin once. Do not uninstall it: activation runs the idempotent migration and preserves settings, clients, grants, and tokens.

## Endpoints

- `mcp.php` — authenticated Streamable HTTP MCP endpoint
- `mcp-public.php` — guest-only Streamable HTTP endpoint
- `mcp-oauth.php?action=authorize` — authorization endpoint
- `mcp-oauth.php?action=token` — token endpoint
- `mcp-oauth.php?action=register` — dynamic client registration
- `mcp-oauth.php?action=revoke` — token revocation
- `mcp-oauth.php?action=authorization-server-metadata` — authorization server metadata
- `mcp-oauth.php?action=protected-resource-metadata` — protected resource metadata

OAuth clients are public clients: no client secret is issued. Authorization Code requests require PKCE S256 and an exact registered redirect URI. Only HTTPS redirect URIs are accepted, except loopback HTTP addresses for native clients. Access and refresh tokens are stored only as SHA-256 hashes. Refresh tokens rotate, and reuse revokes the complete token family.

## Scopes and tools

| Scope | Tools |
|---|---|
| `forum:read` | `list_forums`, `list_threads`, `search_threads`, `get_thread`, `list_posts`, `get_post`, `list_recent_threads`, `list_subscribed_threads` |
| `forum:write` | `create_thread`, `create_post` |
| `pm:read` | `list_private_message_folders`, `list_private_messages`, `get_private_message` |
| `pm:write` | `send_private_message` |
| `profile:read` | `get_current_user` |
| `offline_access` | permits issuance of rotating refresh tokens |

All list tools use opaque cursors and accept at most 50 items. Forum and post content is returned as raw MyCode. Read tools do not update last-visit, online, read, or PM status. Write calls require an `idempotency_key`; attachments, polls, edits, and deletes are intentionally outside version 1.

`list_threads` defaults to threads with the most recent activity first and can also sort by creation time, subject, reply count, or view count in either direction. `search_threads` can search all accessible searchable forums, or one forum, in titles only or in titles and post bodies. It respects MyBB's `cansearch`, `unsearchable`, visibility, own-thread, and minimum search-word-length rules.

Password-protected forums and their descendants are never exposed through MCP, even when the connected user has visited them in a browser. All other visibility, moderation, own-thread, posting, suspension, PM, flood, ignore-list, and quota rules are delegated to or checked against MyBB.

## User and administrator controls

Users can inspect permissions and revoke authorized applications in **User CP → Connected applications**. Administrators can configure the endpoint and each tool, select authorizing primary or additional user groups through MyBB's native group selector, revoke dynamic clients, inspect grants, and review write audit entries in **ACP → Configuration → MyBB MCP Server**.

The `mybb_mcp_cleanup` MyBB task removes expired protocol state. Deactivation disables the task and endpoints; uninstalling removes MCP tables, settings, templates, and the task.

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

The project uses the official PHP MCP SDK pinned to `0.7.0`. See [SECURITY.md](SECURITY.md) before changing authentication, bootstrap behavior, or authorization queries.
