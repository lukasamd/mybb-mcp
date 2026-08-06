# Security policy

Report vulnerabilities privately to the forum operator or project maintainer. Do not include access tokens, private messages, forum database dumps, or exploitable details in a public issue.

Production deployments must use HTTPS, keep the MyBB Board URL canonical, restrict allowed OAuth groups, and enable only required tools. The public endpoint is disabled by default. Web-server logs should redact `Authorization` headers and OAuth query parameters.

Access and refresh tokens are stateful compact JWE values encrypted with separate AES-256-GCM keys. Encryption does not sender-constrain a bearer token or make a stolen token unusable, so TLS, short access-token lifetimes, resource binding, refresh rotation and log redaction remain mandatory.

The persistent JWE keyring defaults to `inc/mybb_mcp-secrets/jwe-keyring.php`; an absolute path outside the document root can be selected with `MYBB_MCP_KEY_DIRECTORY` in `inc/config.php`. Restrict filesystem access to the PHP/MyBB account, keep the keyring out of web-published backups, and back it up securely with the database. Deactivation and uninstall intentionally preserve it. Do not edit, rotate or replace it manually: a corrupt keyring fails closed, while generating a replacement during activation revokes all existing token families.

CIMD makes bounded outbound HTTPS requests from the forum host. Use **Allowed CIMD hosts** when only known client domains should be trusted. Do not weaken the public-address DNS checks, address pinning, TLS verification, redirect ban, or response-size limits, and never add a production exception for localhost or private networks.

MCP endpoints intentionally bootstrap `inc/init.php` without `global.php` and then load an identity explicitly. This prevents MyBB browser sessions from changing the MCP identity or causing last-visit/online side effects. Do not replace that bootstrap with `global.php`. The browser-facing OAuth endpoint does use the normal MyBB session and CSRF protection.

Never log raw tokens, decrypted token claims, authorization codes, PKCE verifiers, PM bodies, post bodies, or idempotency keys. Token identifiers and transient request handles are stored as one-way hashes. Database backups still contain private forum and PM data and must be protected accordingly.
