mod common;

use std::future::Future;
use std::pin::Pin;

use laravel::auth::{Authenticatable, Authenticate, Authenticated};
use laravel::http::Json;
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    CloudflareAccessGuard, CloudflareAccessGuardWithResolver, ConfigurationRegistry, Principal,
    ResolvedPrincipal, UserPrincipal, VerifyCloudflareAccessToken, cloudflare_access,
};
use serde_json::json;

#[derive(Clone, Debug)]
struct AppUser {
    id: i64,
}

impl Authenticatable for AppUser {
    type Id = i64;

    fn auth_id(&self) -> Self::Id {
        self.id
    }

    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct EmailResolver;

impl laravel_cloudflare_zero_trust::ApplicationUserResolver for EmailResolver {
    type User = AppUser;

    fn resolve(
        &self,
        principal: &UserPrincipal,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Self::User>>> + Send + '_>> {
        let email = principal.email().to_owned();
        Box::pin(async move {
            if email == "user@example.com" {
                Ok(Some(AppUser { id: 42 }))
            } else {
                Ok(None)
            }
        })
    }
}

struct NoneResolver;

impl laravel_cloudflare_zero_trust::ApplicationUserResolver for NoneResolver {
    type User = AppUser;

    fn resolve(
        &self,
        _principal: &UserPrincipal,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Self::User>>> + Send + '_>> {
        Box::pin(async { Ok(None) })
    }
}

struct AlwaysUserResolver;

impl laravel_cloudflare_zero_trust::ApplicationUserResolver for AlwaysUserResolver {
    type User = AppUser;

    fn resolve(
        &self,
        _principal: &UserPrincipal,
    ) -> Pin<Box<dyn Future<Output = laravel::Result<Option<Self::User>>> + Send + '_>> {
        Box::pin(async { Ok(Some(AppUser { id: 1 })) })
    }
}

fn create_with_resolver() -> Application {
    common::configure()
        .with_services(|services| {
            services.singleton(|app| async move {
                let registry = app.resolve::<ConfigurationRegistry>().await?;
                let verifier = app.resolve::<VerifyCloudflareAccessToken>().await?;
                let inner = CloudflareAccessGuard::new("internal-api", registry, verifier);
                Ok(CloudflareAccessGuardWithResolver::new(inner, EmailResolver))
            });
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .get(
                        "/resolved",
                        |Authenticated(user): Authenticated<ResolvedPrincipal<AppUser>>| async move {
                            let (id, is_principal) = match &user {
                                ResolvedPrincipal::Application(app_user) => {
                                    (json!(app_user.auth_id()), false)
                                }
                                ResolvedPrincipal::Access(Principal::User(principal)) => {
                                    (json!(principal.subject()), true)
                                }
                                ResolvedPrincipal::Access(Principal::Service(service)) => {
                                    (json!(service.common_name()), false)
                                }
                            };

                            Json(json!({
                                "id": id,
                                "is_principal": is_principal,
                            }))
                        },
                    )
                    .middleware(cloudflare_access("internal-api"))
                    .middleware(Authenticate::via::<
                        CloudflareAccessGuardWithResolver<EmailResolver>,
                    >());
            });
        })
        .create()
}

#[laravel::test(app = create_with_resolver)]
async fn resolves_an_application_user_through_the_guard_resolver(app: Application) {
    let _http = common::fake_certs();

    app.get("/resolved")
        .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
        .await
        .assert_ok()
        .assert_json(json!({
            "id": 42,
            "is_principal": false,
        }));
}

#[laravel::test]
async fn falls_back_to_user_principal_when_resolver_returns_none() {
    let app = common::configure()
        .with_services(|services| {
            services.singleton(|app| async move {
                let registry = app.resolve::<ConfigurationRegistry>().await?;
                let verifier = app.resolve::<VerifyCloudflareAccessToken>().await?;
                let inner = CloudflareAccessGuard::new("internal-api", registry, verifier);
                Ok(CloudflareAccessGuardWithResolver::new(inner, NoneResolver))
            });
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .get(
                        "/fallback",
                        |Authenticated(user): Authenticated<ResolvedPrincipal<AppUser>>| async move {
                            Json(json!({
                                "is_principal": matches!(
                                    &user,
                                    ResolvedPrincipal::Access(Principal::User(_))
                                ),
                                "id": user.auth_id(),
                            }))
                        },
                    )
                    .middleware(cloudflare_access("internal-api"))
                    .middleware(Authenticate::via::<
                        CloudflareAccessGuardWithResolver<NoneResolver>,
                    >());
            });
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();

        app.get("/fallback")
            .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
            .await
            .assert_ok()
            .assert_json(json!({
                "is_principal": true,
                "id": "7335d417-61da-459d-899c-0a01c76a2f94",
            }));
    })
    .await;
}

#[laravel::test]
async fn passes_service_principals_through_untouched() {
    let app = common::configure()
        .with_services(|services| {
            services.singleton(|app| async move {
                let registry = app.resolve::<ConfigurationRegistry>().await?;
                let verifier = app.resolve::<VerifyCloudflareAccessToken>().await?;
                let inner = CloudflareAccessGuard::new("internal-api", registry, verifier);
                Ok(CloudflareAccessGuardWithResolver::new(inner, AlwaysUserResolver))
            });
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .get(
                        "/service",
                        |Authenticated(user): Authenticated<ResolvedPrincipal<AppUser>>| async move {
                            Json(json!({
                                "service": matches!(
                                    &user,
                                    ResolvedPrincipal::Access(Principal::Service(_))
                                ),
                                "id": user.auth_id(),
                            }))
                        },
                    )
                    .middleware(cloudflare_access("internal-api"))
                    .middleware(Authenticate::via::<
                        CloudflareAccessGuardWithResolver<AlwaysUserResolver>,
                    >());
            });
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();

        app.get("/service")
            .header("Cf-Access-Jwt-Assertion", common::service_token(json!({})))
            .await
            .assert_ok()
            .assert_json(json!({
                "service": true,
                "id": "service-client-id.access",
            }));
    })
    .await;
}
