# Changelog

## 2.1.0

### Fixes & Reliability
- Fixed CORS preflight (`OPTIONS`) on `mcp.php` and `mcp-public.php`, exposed `WWW-Authenticate` alongside `Mcp-Session-Id`, emitted CORS headers on error responses, and added CORS + `OPTIONS` support to non-cookie OAuth API endpoints and `.well-known/*` discovery endpoints.
- Eliminated duplicate access-token validation per MCP request and debounced `last_used_at` updates to reduce database write load.
- Replaced single-shot CAS updates in `RateLimiter` with atomic SQL increments and accurate `Retry-After` values so concurrent MCP tool calls do not trigger false `429` responses.
- Fixed `create_post` failing on threads with 82–85 character titles by safely truncating `RE: ` subjects to MyBB's 85-character limit.
- Fixed `list_recent_threads` and `list_subscribed_threads` to order by `lastpost DESC`, push forum/own-thread scoping into SQL (eliminating N+1 queries and silent truncation), and use exact `limit + 1` pagination across all list tools.
- Fixed private-message `folder_id` consistency so Inbox messages return `folder_id: 0` matching `list_private_message_folders`.
- Switched machine-to-machine OAuth actions (`metadata`, `register`, `token`, `revoke`) and `.well-known/*` discovery endpoints from `global.php` to `inc/init.php` with `NO_ONLINE` and `Settings::enabled()` checks so they work reliably without creating guest sessions or returning HTML when the board is closed.
- Fixed case-insensitive `search_threads` and `search_users` on PostgreSQL (`ILIKE`), `list_posts` ordering (`dateline, pid`), `IdentityLoader` `usergroup_displaygroup()` `false` guard, `SchemaInstaller` `TABLE_PREFIX` index names on PostgreSQL/SQLite, and ACP PHP 8.1+ null-safe rendering and `&mdash;` escaping.

### Security & Hardening
- Added request-argument fingerprinting and short in-progress leases to `IdempotencyStore`; idempotent write replays no longer consume write rate limits or duplicate audit rows.
- Added IP rate limiting on OAuth `authorize`, `token`, and `revoke` endpoints, plus dedicated search rate limits, MyBB `searchfloodtime` enforcement, and a default-off toggle (`mybb_mcp_public_body_search`) blocking heavy post-body searches on the public endpoint.
- Explicitly rejected banned user groups (`isbannedgroup = 1`) in `IdentityLoader` and `OAuthService` even when all groups (`-1`) are selected.
- Added HMAC-keyed `ip_hash` in `AuditLogger`, OAuth security event auditing (code reuse, refresh reuse, CIMD revision revocations, admin revocations, key rotations), and cleanup task pruning for expired token families, aged audit logs, and stale revoked DCR clients (while preserving CIMD tombstones).
- Enforced RFC 6750 §3.1 on missing Bearer tokens, OAuth 2.1 authorization-code reuse family revocation, grant/user validation during code exchange, expanded IPv6 blocklist (`::/96`, `::ffff:0:0:0/96`), and localized human-readable scope descriptions with pre-consent eligibility checks and HTML error pages on the consent screen.

### Protocol, Tools & Operations
- Added zero-downtime JWE key rotation (`rotate`) and retired-key pruning (`pruneRetired`) in `JweKeyStore` and the ACP Overview diagnostics panel.
- Added ACP individual grant revocation, CIMD cache purge action, pagination and filtering on Clients/Grants/Audit tabs, and a runtime/OAuth health diagnostics card.
- Added RFC 8252 §7.3 loopback ephemeral port matching for native clients, CIMD conditional `ETag`/`If-Modified-Since` (`304 Not Modified`) revalidation, omitted-scope defaulting, omitted-state cleanup, and omitted-resource compatibility on refresh grants.
- Added MCP Resources (`mybb://board/stats`, `mybb://forums`, `mybb://me`), Resource Templates (`mybb://thread/{thread_id}`, `mybb://post/{post_id}`), and Prompts (`summarize_thread`, `draft_reply`, `triage_unread_pms`, `forum_digest`).
- Added new read/write/moderation tools: `list_announcements`, `get_board_stats`, `list_thread_prefixes`, `get_user`, `search_users`, `list_user_threads`, `list_user_posts`, `edit_post`, `subscribe_thread`, `unsubscribe_thread`, and opt-in moderation tools (`list_unapproved_threads`, `list_unapproved_posts`, `moderate_thread`, `moderate_post` under `mod:read`/`mod:write`, disabled by default).
- Added reverse/tail pagination (`direction`, `since`) and optional `plain_text` MyCode stripping on posts/announcements/PMs, `prefix_id`/`subscription` options on `create_thread`, and enriched `list_forums` (`disporder`, `can_post_threads`) and thread summaries (`sticky`, `closed`, `prefix`, `first_post_id`, `has_poll`).
- Updated `mcp/sdk` from `0.7.0` to `0.7.1` to address CVE-2026-53965 (`GHSA-7m52-jw36-44r3`).
- Updated plugin compatibility to `18*`, expanded PHPStan level 8 to entrypoints and ACP, added `composer lint`, and expanded the test suite with SQLite-backed runtime, JWE rotation, OAuth/CIMD, and MyBB tool tests.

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
