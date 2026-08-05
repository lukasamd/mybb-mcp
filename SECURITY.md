# Security policy

Report vulnerabilities privately to the forum operator or project maintainer. Do not include access tokens, private messages, forum database dumps, or exploitable details in a public issue.

Production deployments must use HTTPS, keep the MyBB Board URL canonical, restrict allowed OAuth groups, and enable only required tools. The public endpoint is disabled by default. Web-server logs should redact `Authorization` headers and OAuth query parameters.

CIMD makes bounded outbound HTTPS requests from the forum host. Use **Allowed CIMD hosts** when only known client domains should be trusted. Do not weaken the public-address DNS checks, address pinning, TLS verification, redirect ban, or response-size limits, and never add a production exception for localhost or private networks.

MCP endpoints intentionally bootstrap `inc/init.php` without `global.php` and then load an identity explicitly. This prevents MyBB browser sessions from changing the MCP identity or causing last-visit/online side effects. Do not replace that bootstrap with `global.php`. The browser-facing OAuth endpoint does use the normal MyBB session and CSRF protection.

Never log raw tokens, authorization codes, PKCE verifiers, PM bodies, post bodies, or idempotency keys. Stored tokens and transient request handles are one-way hashes. Database backups still contain private forum and PM data and must be protected accordingly.
