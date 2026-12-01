//! Security-first Cloudflare Access (Zero Trust) authentication for Laravel for Rust.

pub mod auth;
pub mod configuration;
pub mod enrich;
pub mod enums;
pub mod error;
pub mod events;
pub mod identity;
pub mod jwks;
pub mod jwt;
pub mod middleware;
pub mod principals;
pub mod provider;
pub mod support;
pub mod time_util;
pub mod verify;

pub use auth::{
    ApplicationUserResolver, CloudflareAccessGuard, CloudflareAccessGuardWithResolver,
    ResolvedPrincipal,
};
pub use configuration::{
    AccountConfig, ApplicationConfig, CloudflareZeroTrustConfig, ConfigurationRegistry,
};
pub use enrich::EnrichCloudflareAccessIdentity;
pub use enums::PrincipalKind;
pub use error::CloudflareZeroTrustError;
pub use events::{
    AccessAuthenticated, AccessAuthenticationFailed, IdentityEnriched, JwksRefreshFailed,
    JwksRefreshed,
};
pub use identity::AccessIdentity;
pub use jwks::{CachedJwksProvider, JwksProvider};
pub use jwt::VerifiedAccessToken;
pub use middleware::{AuthenticateCloudflareAccess, cloudflare_access};
pub use principals::{Principal, ServicePrincipal, UserPrincipal};
pub use provider::CloudflareZeroTrustServiceProvider;
pub use support::Access;
pub use verify::VerifyCloudflareAccessToken;
