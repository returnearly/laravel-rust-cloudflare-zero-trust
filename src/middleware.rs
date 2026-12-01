use std::collections::BTreeMap;

use laravel::http::{IntoResponse, Json, Middleware, Next, Request, Response, StatusCode};
use serde_json::json;

use crate::configuration::ConfigurationRegistry;
use crate::error::{CloudflareZeroTrustError, context_map, ctx_str};
use crate::events::{AccessAuthenticated, AccessAuthenticationFailed};
use crate::jwt::VerifiedAccessToken;
use crate::verify::VerifyCloudflareAccessToken;

pub const CONTEXT_KEY: &str = "cloudflare_zero_trust.verified_token";

/// Route middleware that verifies Cloudflare Access JWTs for a named application.
#[derive(Debug, Clone)]
pub struct AuthenticateCloudflareAccess {
    application: String,
}

impl AuthenticateCloudflareAccess {
    pub fn new(application: impl Into<String>) -> Self {
        Self {
            application: application.into(),
        }
    }

    pub fn application(&self) -> &str {
        &self.application
    }
}

/// Construct middleware for a Cloudflare Access application name.
///
/// ```ignore
/// route.get("/reports", reports::index).middleware(cloudflare_access("internal-api"));
/// ```
pub fn cloudflare_access(application: impl Into<String>) -> AuthenticateCloudflareAccess {
    AuthenticateCloudflareAccess::new(application)
}

impl Middleware for AuthenticateCloudflareAccess {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let registry = laravel::resolve::<ConfigurationRegistry>().await?;

        if !registry.enabled() {
            return Ok(next.run(request).await);
        }

        if self.application.trim().is_empty() {
            let error = CloudflareZeroTrustError::invalid_configuration(
                "The cloudflare-access middleware requires an application name.",
                BTreeMap::new(),
            );
            return Ok(deny(&request, &error));
        }

        match registry.application(&self.application) {
            Ok(application) if !application.enabled => {
                return Ok(next.run(request).await);
            }
            Ok(_) => {}
            Err(error) => return Ok(deny(&request, &error)),
        }

        match authenticate(&registry, &self.application, &mut request).await {
            Ok(()) => Ok(next.run(request).await),
            Err(error) => {
                let _ = AccessAuthenticationFailed {
                    reason_code: error.reason_code().to_owned(),
                    account: error.account().map(str::to_owned),
                    application: Some(self.application.clone()),
                    context: error.context().clone(),
                }
                .dispatch()
                .await;

                Ok(deny(&request, &error))
            }
        }
    }
}

async fn authenticate(
    registry: &ConfigurationRegistry,
    application_name: &str,
    request: &mut Request,
) -> Result<(), CloudflareZeroTrustError> {
    let verifier = laravel::resolve::<VerifyCloudflareAccessToken>()
        .await
        .map_err(|error| {
            CloudflareZeroTrustError::invalid_configuration(
                format!("Unable to resolve Cloudflare Access verifier: {error}"),
                BTreeMap::new(),
            )
        })?;

    let token = token_from_request(request, registry.header())?;
    let application = registry.application(application_name)?.clone();
    let account = registry.account_for_application(application_name)?.clone();

    let verified = verifier.handle(&token, &account, &application).await?;
    store_verified_token(request, verified.clone());

    let _ = AccessAuthenticated {
        account: account.name.clone(),
        application: application_name.to_owned(),
        principal_kind: verified.principal.kind(),
        context: context_map([("kid", ctx_str(verified.kid().unwrap_or_default()))]),
    }
    .dispatch()
    .await;

    Ok(())
}

pub fn token_from_request(
    request: &Request,
    header: &str,
) -> Result<String, CloudflareZeroTrustError> {
    request
        .header(header)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            CloudflareZeroTrustError::missing_token(context_map([("header", ctx_str(header))]))
        })
}

pub fn store_verified_token(request: &mut Request, verified: VerifiedAccessToken) {
    request.extensions_mut().insert(verified.clone());
    laravel::context::add_hidden(CONTEXT_KEY, verified);
}

pub fn verified_token_from_request(request: &Request) -> Option<VerifiedAccessToken> {
    request
        .extension::<VerifiedAccessToken>()
        .cloned()
        .or_else(|| laravel::context::get_hidden(CONTEXT_KEY))
}

pub fn verified_token_from_context() -> Option<VerifiedAccessToken> {
    laravel::context::get_hidden(CONTEXT_KEY)
}

fn deny(request: &Request, error: &CloudflareZeroTrustError) -> Response {
    let status = StatusCode::from_u16(error.status()).unwrap_or(StatusCode::UNAUTHORIZED);
    let message = error.client_message();

    if request.expects_json() || request.wants_json() {
        (status, Json(json!({ "message": message }))).into_response()
    } else {
        (status, message).into_response()
    }
}
