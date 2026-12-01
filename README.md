# Cloudflare Zero Trust for Laravel (Rust)

Security-first [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/) (Zero Trust) authentication for [Laravel for Rust](https://laravel.com/rust/docs).

When you put an application behind Cloudflare Access, Cloudflare authenticates every request at the edge — via your identity provider for humans, or via service tokens for machines — and forwards a signed JWT to your origin in the `Cf-Access-Jwt-Assertion` header. This crate verifies that JWT cryptographically and turns it into first-class Laravel for Rust authentication primitives:

- **Route middleware** that fails closed: signature, issuer, audience, expiry, and claim-shape checks before anything is trusted
- **Typed principals** — SSO users and service tokens are distinct, verified identities
- **Multiple accounts and applications** — protect APIs and admin surfaces with different Access policies
- **A request guard** for `Authenticate::via`, `Authenticated<Principal>`, and `request.user::<Principal>()`
- **Optional application user resolution** — map Access users onto your own `Authenticatable` type
- **On-demand identity enrichment** — groups, IdP attributes, and device posture fetched lazily and cached
- **Cached, rate-limited JWKS handling** with automatic key-rotation recovery and stale-key fallback
- **Events for observability** on authentication success/failure and JWKS/identity lifecycle
- **Request-scoped state** — safe under long-lived workers

This is the Rust port of [`returnearly/laravel-cloudflare-zero-trust`](https://github.com/returnearly/laravel-cloudflare-zero-trust), maintaining behavioral and security parity with the PHP package.

## How it works

```
Browser / API client
        │
        ▼
Cloudflare Access (edge)  ── authenticates via IdP SSO or service token
        │
        ▼  adds Cf-Access-Jwt-Assertion: <signed JWT>
Your Laravel for Rust origin
        │
        ▼
cloudflare_access("app-name") middleware
   1. Reads the JWT from the assertion header
   2. Verifies RS256 signature against your team's JWKS (cached)
   3. Validates issuer, audience, expiry, and token type
   4. Classifies the request as a user or service principal
   5. Rejects with 401/403/500/503 — or lets the request through
```

The package never trusts unverified input: principal classification happens only *after* cryptographic verification, and `CF-Access-Client-Id` / `CF-Access-Client-Secret` headers are never treated as origin credentials.

## Requirements

- Rust 1.99+
- Laravel for Rust `0.1.x`
- An application protected by Cloudflare Access (typically via [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/))

## Installation

```toml
[dependencies]
laravel-cloudflare-zero-trust = "0.1"
laravel-rust = { version = "0.1", default-features = false }
```

Register the provider in your application builder:

```rust
use laravel::Application;
use laravel_cloudflare_zero_trust::CloudflareZeroTrustServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(CloudflareZeroTrustServiceProvider);
    })
```

## Quick start

**1.** Find your **team domain** (Cloudflare Zero Trust dashboard → Settings → Custom Pages) and the **Application Audience (AUD) tag** for each Access application.

**2.** Configure accounts and applications in `with_config`:

```rust
use laravel_cloudflare_zero_trust::{
    CloudflareZeroTrustConfig, PrincipalKind,
};

.with_config(|config, _| {
    let package = config.section_mut::<CloudflareZeroTrustConfig>();
    package
        .account_mut("acme")
        .team_domain("https://acme.cloudflareaccess.com")
        .expect("team domain")
        .application("internal-api")
        .audience([std::env::var("CLOUDFLARE_INTERNAL_API_AUD").expect("AUD")])
        .expect("audience")
        .principals([PrincipalKind::User, PrincipalKind::Service])
        .expect("principals");
})
```

Environment variables also configure package defaults such as `CLOUDFLARE_ZERO_TRUST_ENABLED`, `CLOUDFLARE_ZERO_TRUST_CLOCK_LEEWAY`, JWKS timeouts/TTL/rate limits, and identity enrichment timeouts.

**3.** Protect routes:

```rust
use laravel_cloudflare_zero_trust::cloudflare_access;

routing.routes(|route| {
    route
        .get("/reports", reports::index)
        .middleware(cloudflare_access("internal-api"));
});
```

**4.** Use the verified identity:

```rust
use laravel_cloudflare_zero_trust::Access;

Access::user().map(|user| user.email().to_owned());
Access::service().map(|service| service.common_name().to_owned());
```

Invalid, expired, or missing tokens are rejected before your route runs.

## Request guard

Register a `CloudflareAccessGuard` in your application services and protect routes with `Authenticate::via`:

```rust
use laravel::auth::Authenticate;
use laravel_cloudflare_zero_trust::{
    CloudflareAccessGuard, ConfigurationRegistry, Principal, VerifyCloudflareAccessToken,
};

.with_services(|services| {
    services.singleton(|app| async move {
        let registry = app.resolve::<ConfigurationRegistry>().await?;
        let verifier = app.resolve::<VerifyCloudflareAccessToken>().await?;
        Ok(CloudflareAccessGuard::new("internal-api", registry, verifier))
    });
})
.with_routing(|routing, _| {
    routing.routes(|route| {
        route
            .get("/me", |Authenticated(user): Authenticated<Principal>| async move {
                Json(json!({ "id": user.auth_id() }))
            })
            .middleware(cloudflare_access("internal-api"))
            .middleware(Authenticate::via::<CloudflareAccessGuard>());
    });
})
```

To map SSO users onto your own model, use `CloudflareAccessGuardWithResolver` and `ApplicationUserResolver`. Service principals pass through untouched; a `None` resolver result falls back to `UserPrincipal`.

## Identity enrichment

Call `Access::identity().await` (or `try_identity` / `has_group`) only when you need IdP groups or device posture. Enrichment is disabled globally or per application via `identity_enabled`, fails closed with `IdentityUnavailable`, and caches responses until the JWT expires.

## Security

See [SECURITY.md](SECURITY.md). In short: keep your origin unreachable outside Cloudflare, treat Access JWTs as bearer credentials, and never log raw tokens.

## Testing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## License

MIT. See [LICENSE.md](LICENSE.md).
