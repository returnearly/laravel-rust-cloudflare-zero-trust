mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jsonwebtoken::DecodingKey;
use laravel::auth::{Authenticatable, Authenticate, Authenticated};
use laravel::event;
use laravel::http::{Json, Request};
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    Access, AccessAuthenticationFailed, AccountConfig, CloudflareAccessGuard,
    ConfigurationRegistry, JwksProvider, Principal, VerifyCloudflareAccessToken, cloudflare_access,
};
use serde_json::json;

struct FailingJwks;

impl JwksProvider for FailingJwks {
    fn get_keys<'a>(
        &'a self,
        account: &'a AccountConfig,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        BTreeMap<String, DecodingKey>,
                        laravel_cloudflare_zero_trust::CloudflareZeroTrustError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Err(
                laravel_cloudflare_zero_trust::CloudflareZeroTrustError::jwks_unavailable(
                    "JWKS down.",
                    BTreeMap::from([("account".into(), json!(account.name.clone()))]),
                    None,
                ),
            )
        })
    }

    fn refresh_keys<'a>(
        &'a self,
        account: &'a AccountConfig,
        _kid: Option<&'a str>,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        BTreeMap<String, DecodingKey>,
                        laravel_cloudflare_zero_trust::CloudflareZeroTrustError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        self.get_keys(account)
    }
}

fn configure_with_routes() -> laravel::foundation::ApplicationBuilder {
    common::configure()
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
                    .get("/internal", |request: Request| async move {
                        let principal = Access::principal_from(&request);
                        Json(json!({
                            "kind": principal.as_ref().map(|p| p.kind().as_str()),
                            "email": Access::user_from(&request).map(|user| user.email().to_owned()),
                            "common_name": Access::service_from(&request)
                                .map(|service| service.common_name().to_owned()),
                        }))
                    })
                    .middleware(cloudflare_access("internal-api"));

                route
                    .get("/horizon", || async { Json(json!({ "ok": true })) })
                    .middleware(cloudflare_access("horizon"));

                route
                    .get("/guarded", |Authenticated(user): Authenticated<Principal>| async move {
                        Json(json!({
                            "auth": matches!(user, Principal::User(_)),
                            "same": user.auth_id(),
                        }))
                    })
                    .middleware(cloudflare_access("internal-api"))
                    .middleware(Authenticate::via::<CloudflareAccessGuard>());

                route
                    .get(
                        "/service-guard",
                        |Authenticated(user): Authenticated<Principal>| async move {
                            Json(json!({
                                "service": matches!(user, Principal::Service(_)),
                                "id": user.auth_id(),
                            }))
                        },
                    )
                    .middleware(cloudflare_access("internal-api"))
                    .middleware(Authenticate::via::<CloudflareAccessGuard>());
            });
        })
}

fn create_with_routes() -> Application {
    configure_with_routes().create()
}

#[laravel::test(app = create_with_routes)]
async fn allows_a_valid_user_jwt_through_middleware(app: Application) {
    let _http = common::fake_certs();

    app.get("/internal")
        .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
        .await
        .assert_ok()
        .assert_json(json!({
            "kind": "user",
            "email": "user@example.com",
        }));
}

#[laravel::test(app = create_with_routes)]
async fn allows_a_valid_service_jwt_through_middleware(app: Application) {
    let _http = common::fake_certs();

    app.get("/internal")
        .header("Cf-Access-Jwt-Assertion", common::service_token(json!({})))
        .await
        .assert_ok()
        .assert_json(json!({
            "kind": "service",
            "common_name": "service-client-id.access",
        }));
}

#[laravel::test(app = create_with_routes)]
async fn returns_401_when_the_assertion_header_is_missing(app: Application) {
    let _http = common::fake_certs();

    app.get("/internal")
        .header("Accept", "application/json")
        .await
        .assert_unauthorized()
        .assert_json(json!({ "message": "Unauthenticated." }));
}

#[laravel::test(app = create_with_routes)]
async fn returns_401_for_an_invalid_token_without_leaking_details(app: Application) {
    let _http = common::fake_certs();

    app.get("/internal")
        .header("Accept", "application/json")
        .header("Cf-Access-Jwt-Assertion", "not-a-jwt")
        .await
        .assert_unauthorized()
        .assert_json(json!({ "message": "Unauthenticated." }));
}

#[laravel::test(app = create_with_routes)]
async fn rejects_internal_api_tokens_on_the_horizon_application(app: Application) {
    let _http = common::fake_certs();

    app.get("/horizon")
        .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
        .await
        .assert_unauthorized();
}

#[laravel::test(app = create_with_routes)]
async fn allows_horizon_tokens_only_on_horizon(app: Application) {
    let _http = common::fake_certs();
    let token = common::user_token(json!({ "aud": ["horizon-aud"] }));

    app.get("/horizon")
        .header("Cf-Access-Jwt-Assertion", &token)
        .await
        .assert_ok();

    app.get("/internal")
        .header("Cf-Access-Jwt-Assertion", &token)
        .await
        .assert_unauthorized();
}

#[laravel::test(app = create_with_routes)]
async fn returns_403_for_a_cryptographically_valid_but_disallowed_principal(app: Application) {
    let _http = common::fake_certs();

    app.get("/horizon")
        .header("Accept", "application/json")
        .header(
            "Cf-Access-Jwt-Assertion",
            common::service_token(json!({ "aud": ["horizon-aud"] })),
        )
        .await
        .assert_forbidden()
        .assert_json(json!({ "message": "Forbidden." }));
}

#[laravel::test]
async fn bypasses_validation_when_explicitly_disabled() {
    let app = configure_with_routes()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.enabled = false;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();
        app.get("/internal").await.assert_ok();
    })
    .await;
}

#[laravel::test]
async fn bypasses_validation_when_the_application_is_disabled() {
    let app = configure_with_routes()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package
                .accounts
                .get_mut("acme")
                .unwrap()
                .application("internal-api")
                .set_enabled(false);
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();
        app.get("/internal").await.assert_ok();
        app.get("/horizon").await.assert_unauthorized();
    })
    .await;
}

#[laravel::test(app = create_with_routes)]
async fn does_not_bypass_validation_merely_because_the_environment_is_local(app: Application) {
    let _http = common::fake_certs();
    // Package never bypasses based on APP_ENV / environment name.
    app.get("/internal").await.assert_unauthorized();
}

#[laravel::test(app = create_with_routes)]
async fn reuses_the_middleware_verified_token_in_the_guard(app: Application) {
    let _http = common::fake_certs();

    app.get("/guarded")
        .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
        .await
        .assert_ok()
        .assert_json(json!({
            "auth": true,
            "same": "7335d417-61da-459d-899c-0a01c76a2f94",
        }));
}

#[laravel::test(app = create_with_routes)]
async fn exposes_service_principals_through_the_guard(app: Application) {
    let _http = common::fake_certs();

    app.get("/service-guard")
        .header("Cf-Access-Jwt-Assertion", common::service_token(json!({})))
        .await
        .assert_ok()
        .assert_json(json!({
            "service": true,
            "id": "service-client-id.access",
        }));
}

#[laravel::test(app = create_with_routes)]
async fn scopes_verified_tokens_to_the_current_request_only(app: Application) {
    let _http = common::fake_certs();
    let registry = app.resolve::<ConfigurationRegistry>().await;
    let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

    let verified = verifier
        .handle(
            common::user_token(json!({})),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    assert!(Access::token().is_none());

    laravel::context::add_hidden(
        laravel_cloudflare_zero_trust::middleware::CONTEXT_KEY,
        verified.clone(),
    );

    assert_eq!(
        Access::user()
            .map(|user| user.email().to_owned())
            .as_deref(),
        Some("user@example.com")
    );

    let _ = verified;
}

#[laravel::test]
async fn returns_503_when_jwks_is_unavailable_and_no_cache_exists() {
    let app = configure_with_routes()
        .with_services(|services| {
            services.instance_as(Arc::new(FailingJwks) as Arc<dyn JwksProvider>);
            services.singleton(|app| async move {
                let registry = app.resolve::<ConfigurationRegistry>().await?;
                let verifier = app.resolve::<VerifyCloudflareAccessToken>().await?;
                Ok(CloudflareAccessGuard::new(
                    "internal-api",
                    registry,
                    verifier,
                ))
            });
        })
        .create();

    common::in_app(&app, || async {
        app.get("/internal")
            .header("Accept", "application/json")
            .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
            .await
            .assert_status(503)
            .assert_json(json!({ "message": "Service Unavailable." }));
    })
    .await;
}

#[laravel::test]
async fn leaves_the_guard_unauthenticated_when_validation_is_disabled() {
    let app = configure_with_routes()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.enabled = false;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();

        app.get("/internal")
            .header("Cf-Access-Jwt-Assertion", common::user_token(json!({})))
            .await
            .assert_ok();

        // Disabled mode bypasses middleware without authenticating a principal.
        assert!(Access::principal().is_none());
    })
    .await;
}

#[laravel::test(app = create_with_routes)]
async fn dispatches_authentication_failed_events_without_the_raw_jwt(app: Application) {
    let _http = common::fake_certs();
    let events = event::fake().only::<AccessAuthenticationFailed>();

    app.get("/internal")
        .header("Accept", "application/json")
        .header("Cf-Access-Jwt-Assertion", "not-a-jwt")
        .await
        .assert_unauthorized();

    events.assert_dispatched_where::<AccessAuthenticationFailed>(|event| {
        !event.reason_code.is_empty()
            && !format!("{event:?}").contains("not-a-jwt")
            && !serde_json::to_string(&event.context)
                .unwrap_or_default()
                .contains("not-a-jwt")
    });
}
