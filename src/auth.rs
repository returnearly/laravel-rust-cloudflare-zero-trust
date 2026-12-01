use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::{Authenticatable, RequestGuard};
use laravel::http::Request;

use crate::configuration::ConfigurationRegistry;
use crate::error::CloudflareZeroTrustError;
use crate::jwt::VerifiedAccessToken;
use crate::middleware::{store_verified_token, token_from_request, verified_token_from_request};
use crate::principals::{Principal, UserPrincipal};
use crate::verify::VerifyCloudflareAccessToken;

type ResolveFuture<'a, U> = Pin<Box<dyn Future<Output = laravel::Result<Option<U>>> + Send + 'a>>;

/// Maps an Access user principal onto an application-specific authenticatable user.
pub trait ApplicationUserResolver: Send + Sync + 'static {
    type User: Authenticatable;

    fn resolve(&self, principal: &UserPrincipal) -> ResolveFuture<'_, Self::User>;
}

impl<F, Fut, U> ApplicationUserResolver for F
where
    F: Fn(&UserPrincipal) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = laravel::Result<Option<U>>> + Send + 'static,
    U: Authenticatable,
{
    type User = U;

    fn resolve(&self, principal: &UserPrincipal) -> ResolveFuture<'_, Self::User> {
        Box::pin(self(principal))
    }
}

/// A principal that may have been resolved onto an application user.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ResolvedPrincipal<U> {
    Application(U),
    Access(Principal),
}

impl<U> Authenticatable for ResolvedPrincipal<U>
where
    U: Authenticatable,
    U::Id: ToString,
{
    type Id = String;

    fn auth_id(&self) -> Self::Id {
        match self {
            Self::Application(user) => user.auth_id().to_string(),
            Self::Access(principal) => principal.auth_id(),
        }
    }

    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        match self {
            Self::Application(user) => user.auth_password(),
            Self::Access(_) => None,
        }
    }

    fn remember_token(&self) -> Option<&str> {
        match self {
            Self::Application(user) => user.remember_token(),
            Self::Access(_) => None,
        }
    }
}

/// Stateless request guard that authenticates Cloudflare Access JWTs.
#[derive(Clone)]
pub struct CloudflareAccessGuard {
    application: String,
    registry: Arc<ConfigurationRegistry>,
    verifier: Arc<VerifyCloudflareAccessToken>,
}

impl CloudflareAccessGuard {
    pub fn new(
        application: impl Into<String>,
        registry: Arc<ConfigurationRegistry>,
        verifier: Arc<VerifyCloudflareAccessToken>,
    ) -> Self {
        Self {
            application: application.into(),
            registry,
            verifier,
        }
    }

    pub fn application(&self) -> &str {
        &self.application
    }

    async fn verified_token(
        &self,
        request: &Request,
    ) -> Result<VerifiedAccessToken, CloudflareZeroTrustError> {
        if let Some(existing) = verified_token_from_request(request)
            && existing.principal.application_name() == self.application
        {
            return Ok(existing);
        }

        let token = token_from_request(request, self.registry.header())?;
        let application = self.registry.application(&self.application)?;
        let account = self.registry.account_for_application(&self.application)?;
        let verified = self.verifier.handle(&token, account, application).await?;

        // Request is borrowed immutably here; callers that need persistence should use middleware.
        // Store in context for Access helpers within this request.
        laravel::context::add_hidden(crate::middleware::CONTEXT_KEY, verified.clone());

        Ok(verified)
    }
}

impl RequestGuard for CloudflareAccessGuard {
    type User = Principal;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Principal>> {
        if !self.registry.enabled() || self.application.trim().is_empty() {
            return Ok(None);
        }

        if let Ok(application) = self.registry.application(&self.application)
            && !application.enabled
        {
            return Ok(None);
        }

        match self.verified_token(request).await {
            Ok(verified) => Ok(Some(verified.principal)),
            Err(_) => Ok(None),
        }
    }
}

/// Request guard that optionally maps user principals through an application resolver.
#[derive(Clone)]
pub struct CloudflareAccessGuardWithResolver<R> {
    inner: CloudflareAccessGuard,
    resolver: Arc<R>,
    _marker: PhantomData<R>,
}

impl<R> CloudflareAccessGuardWithResolver<R>
where
    R: ApplicationUserResolver,
{
    pub fn new(inner: CloudflareAccessGuard, resolver: R) -> Self {
        Self {
            inner,
            resolver: Arc::new(resolver),
            _marker: PhantomData,
        }
    }
}

impl<R> RequestGuard for CloudflareAccessGuardWithResolver<R>
where
    R: ApplicationUserResolver,
    <R::User as Authenticatable>::Id: ToString,
{
    type User = ResolvedPrincipal<R::User>;

    async fn user(&self, request: &Request) -> laravel::Result<Option<Self::User>> {
        let Some(principal) = self.inner.user(request).await? else {
            return Ok(None);
        };

        match &principal {
            Principal::User(user) => {
                if let Some(resolved) = self.resolver.resolve(user).await? {
                    return Ok(Some(ResolvedPrincipal::Application(resolved)));
                }
                Ok(Some(ResolvedPrincipal::Access(principal)))
            }
            Principal::Service(_) => Ok(Some(ResolvedPrincipal::Access(principal))),
        }
    }
}

/// Helper used by tests to force-store a verified token on a mutable request.
pub fn attach_verified_token(request: &mut Request, verified: VerifiedAccessToken) {
    store_verified_token(request, verified);
}
