# Changelog

## 2.0.0

- Replaced opaque access and refresh credentials with stateful compact JWE tokens using strict `dir`/`A256GCM`, separate purpose-bound keys, authenticated claims, and database-backed revocation.
- Added a persistent, atomically generated JWE keyring with a guarded `inc/` fallback and optional `MYBB_MCP_KEY_DIRECTORY` outside the web root; deactivation and uninstall preserve the keyring.
- Added fail-closed handling for missing or corrupt keys, token size and JOSE header allowlists, claim-to-database binding, tamper tests, and key-change family revocation.
- Made the 1.x upgrade intentionally breaking for issued credentials: activation revokes existing token families while preserving registered clients and grants.
- Added a strict PHP 8.1-compatible compact JWE codec backed by `ext-openssl`, avoiding a large general-purpose JOSE dependency, and declared MyBB's existing `ext-mbstring` requirement explicitly.
- Reduced the production archive size by excluding dependency documentation and development-tool configuration while preserving licenses and runtime metadata, and by using maximum ZIP compression.

## 1.2.0

- Added Client ID Metadata Document (CIMD) discovery for public OAuth clients while retaining Dynamic Client Registration for backward compatibility.
- Added strict HTTPS metadata retrieval with DNS/IP validation, DNS pinning, response-size and timeout bounds, exact redirect matching, and cache controls.
- Added administrator controls for CIMD availability, an optional exact-host allowlist, and per-IP fetch limiting.
- Added a portable metadata cache schema and cleanup, plus DCR/CIMD identity and cache details in ACP and User CP.
- Added `ext-curl` with libcurl 7.61+ as a runtime requirement and updated the development image and CI matrix accordingly.
- Added a fail-closed metadata revision barrier and request/code binding so concurrent security-relevant CIMD changes revoke outstanding authorization state and token families safely; authorization-code-only clients cannot obtain offline access.

## 1.1.0

- Rebuilt the User CP connected-applications page with valid native MyBB layout, an icon, readable permission labels, localized dates, status and action columns, and a clearer empty state.
- Added complete Polish and English labels for the plugin ACP and settings pages.
- Replaced comma-separated group IDs with MyBB's native group selector; primary and additional user groups can both grant access.
- Changed `list_threads` to default to most recently active threads and added sorting by activity, creation time, subject, replies, and views in either direction.
- Added `search_threads` for title-only or title-and-post-body searches across accessible searchable forums or within one forum.
- Added native search-permission and minimum-query-length enforcement.
- Made installation and upgrades idempotent so interrupted installations can safely recover missing tables, indexes, settings, and templates.
- Added strict callback signatures at the MyBB integration boundary, including `mybb_mcp_install_task(bool $enabled): void` and the cleanup task.
- Hardened OAuth metadata and form validation, added anti-framing/referrer/CSP headers, bounded cursor inputs, and made index detection reliable on MySQL, PostgreSQL, and SQLite without suppressing genuine database errors.
- Expanded level-8 static analysis to the plugin entrypoint and task, plus regression tests for group access, callback types, OAuth metadata, cursors, and stable thread pagination.

## 1.0.3

- Fixed false `Invalid Host header` responses caused by a duplicated PSR-7 `Host` header on requests without an `Origin` header.
- Added a regression test for host normalization before DNS rebinding protection.

## 1.0.2

- Added an explicit allowlist for additional HTTP hostnames used by trusted reverse proxies such as Cloudflare.
- Existing installations create the new setting when the plugin is deactivated and activated again.

## 1.0.1

- Fixed plugin class autoloading after moving the bundled Composer vendor directory into a MyBB installation.
- Added a release-layout smoke test that verifies both plugin classes and the MCP SDK before creating the ZIP.

## 1.0.0

- Added public and OAuth-protected Streamable HTTP MCP endpoints.
- Added MyBB-aware forum, thread, post, recent, subscription, profile, and private-message tools.
- Added idempotent thread, post, and PM writes through native MyBB data handlers.
- Added dynamic OAuth client registration, PKCE S256, rotating refresh tokens, revocation, ACP controls, User CP grants, audit logging, cleanup task, and Polish language files.
