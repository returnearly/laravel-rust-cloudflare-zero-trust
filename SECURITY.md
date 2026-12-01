# Security Policy

## Supported versions

Security fixes are accepted for the latest release line targeting currently supported Rust (1.99+) and Laravel for Rust (0.1.x) versions.

| Version | Supported |
|---|---|
| Latest `master` / tagged release | Yes |
| Older tags | Best effort until a supported replacement is published |

## Reporting a vulnerability

Please report security issues privately to `support@returnearly.net` or via GitHub private vulnerability reporting on this repository.

Do not open public issues for vulnerabilities that could lead to authentication bypass, key-refresh amplification, or token disclosure.

We aim to acknowledge private reports within 3 business days.

## Security expectations

This package:

- Validates Cloudflare Access JWTs cryptographically before trusting claims
- Binds tokens to a configured issuer, account-scoped JWKS, and application audience
- Treats service-token client secrets as edge credentials, not origin credentials
- Accepts service-token JWTs when an application enables `service` principals; Cloudflare Access policy decides which tokens can mint those JWTs
- Keeps verified auth state request-scoped (safe for long-lived workers)
- Avoids logging raw JWTs or secrets in events and responses
- Fails closed on configuration and JWKS infrastructure failures

## Deployment threat model

A cryptographically valid Access JWT is a **bearer credential**. Anyone who can present it to your origin can authenticate as that principal until the token expires.

You must prevent direct origin access outside Cloudflare:

- Prefer Cloudflare Tunnel
- Or restrict the origin to Cloudflare egress IP ranges / private networking
- Do not expose the application publicly “behind Access” while still accepting the assertion header from the public internet

Also:

- Use distinct Access applications and audience tags for APIs vs admin UIs
- Rely on Cloudflare Access policy for which service tokens can mint JWTs
- Keep `enabled=true` in every deployed environment (package-level and per application)
- Treat the application cache store as trusted; poisoned shared cache can affect JWKS and identity enrichment

## Stale JWKS behavior

On JWKS refresh failure the package intentionally reuses the last valid key set when one exists. This preserves availability during Cloudflare/JWKS outages, but revoked keys may continue to validate until the cache TTL expires if Cloudflare returns empty/error responses.
