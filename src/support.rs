use std::sync::Arc;

use laravel::http::Request;

use crate::enrich::EnrichCloudflareAccessIdentity;
use crate::error::CloudflareZeroTrustError;
use crate::identity::AccessIdentity;
use crate::jwt::VerifiedAccessToken;
use crate::middleware::{verified_token_from_context, verified_token_from_request};
use crate::principals::{Principal, ServicePrincipal, UserPrincipal};

/// Request-scoped helpers for reading the verified Cloudflare Access identity.
pub struct Access;

impl Access {
    pub fn token() -> Option<VerifiedAccessToken> {
        verified_token_from_context()
    }

    pub fn token_from(request: &Request) -> Option<VerifiedAccessToken> {
        verified_token_from_request(request)
    }

    pub fn principal() -> Option<Principal> {
        Self::token().map(|token| token.principal)
    }

    pub fn principal_from(request: &Request) -> Option<Principal> {
        Self::token_from(request).map(|token| token.principal)
    }

    pub fn user() -> Option<UserPrincipal> {
        Self::principal().and_then(|principal| match principal {
            Principal::User(user) => Some(user),
            Principal::Service(_) => None,
        })
    }

    pub fn user_from(request: &Request) -> Option<UserPrincipal> {
        Self::principal_from(request).and_then(|principal| match principal {
            Principal::User(user) => Some(user),
            Principal::Service(_) => None,
        })
    }

    pub fn service() -> Option<ServicePrincipal> {
        Self::principal().and_then(|principal| match principal {
            Principal::Service(service) => Some(service),
            Principal::User(_) => None,
        })
    }

    pub fn service_from(request: &Request) -> Option<ServicePrincipal> {
        Self::principal_from(request).and_then(|principal| match principal {
            Principal::Service(service) => Some(service),
            Principal::User(_) => None,
        })
    }

    pub fn is_user() -> bool {
        Self::user().is_some()
    }

    pub fn is_service() -> bool {
        Self::service().is_some()
    }

    pub fn common_name() -> Option<String> {
        Self::service().map(|service| service.common_name().to_owned())
    }

    pub fn application_is(application: &str) -> bool {
        Self::principal()
            .map(|principal| principal.application_name() == application)
            .unwrap_or(false)
    }

    pub async fn identity() -> Result<Option<AccessIdentity>, CloudflareZeroTrustError> {
        let Some(token) = Self::token() else {
            return Ok(None);
        };
        let Some(user) = token.principal.as_user().cloned() else {
            return Ok(None);
        };

        if let Some(identity) = user.identity().cloned() {
            return Ok(Some(identity));
        }

        let enricher = laravel::resolve::<EnrichCloudflareAccessIdentity>()
            .await
            .map_err(|error| {
                CloudflareZeroTrustError::identity_unavailable(
                    format!("Unable to resolve identity enricher: {error}"),
                    Default::default(),
                    None,
                )
            })?;

        Ok(Some(enricher.handle(&user, &token).await?))
    }

    pub async fn try_identity() -> Option<AccessIdentity> {
        Self::identity().await.ok().flatten()
    }

    pub async fn has_group(group: &str) -> bool {
        Self::try_identity()
            .await
            .map(|identity| identity.has_group(group))
            .unwrap_or(false)
    }
}

/// Convenience for tests that already hold an Arc enricher.
pub async fn enrich_identity(
    enricher: &EnrichCloudflareAccessIdentity,
    user: &UserPrincipal,
    token: &VerifiedAccessToken,
) -> Result<AccessIdentity, CloudflareZeroTrustError> {
    enricher.handle(user, token).await
}

/// Keep Arc in the public API for callers that resolve services manually.
pub type SharedEnricher = Arc<EnrichCloudflareAccessIdentity>;
