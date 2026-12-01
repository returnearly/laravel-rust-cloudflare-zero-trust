mod common;

use laravel::event;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    Access, ConfigurationRegistry, EnrichCloudflareAccessIdentity, IdentityEnriched, Principal,
    UserPrincipal, VerifyCloudflareAccessToken,
};
use serde_json::json;

fn identity_payload() -> serde_json::Value {
    json!({
        "email": "user@example.com",
        "user_uuid": "7335d417-61da-459d-899c-0a01c76a2f94",
        "geo": "US",
        "ip": "1.2.3.4",
        "idp": {
            "groups": ["Finance-Team", "Engineering"]
        },
        "devicePosture": {
            "disk_encryption": true
        },
        "service_token_status": false
    })
}

fn fake_certs_and_identity() -> client::HttpFake {
    client::fake()
        .with(
            "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
            common::jwks(true),
        )
        .with(
            "https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity",
            identity_payload(),
        )
}

#[laravel::test(app = common::create)]
async fn lazily_enriches_and_caches_identity_until_token_expiry(app: Application) {
    let http = fake_certs_and_identity();
    let events = event::fake().only::<IdentityEnriched>();

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

    let verified = verifier
        .handle(
            &common::user_token(json!({})),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    laravel::context::add_hidden(
        laravel_cloudflare_zero_trust::middleware::CONTEXT_KEY,
        verified,
    );

    assert!(matches!(Access::principal(), Some(Principal::User(_))));

    let identity = Access::identity().await.unwrap().unwrap();
    assert_eq!(identity.email, "user@example.com");
    assert!(identity.has_group("Finance-Team"));
    assert!(Access::has_group("Engineering").await);

    let _ = Access::identity().await.unwrap().unwrap();

    http.assert_sent(|request| request.url().contains("/cdn-cgi/access/certs"));
    http.assert_sent_count(2); // certs + one identity call
    events.assert_dispatched::<IdentityEnriched>();
}

#[laravel::test(app = common::create)]
async fn does_not_call_the_identity_endpoint_during_ordinary_verification(app: Application) {
    let http = fake_certs_and_identity();
    let registry = app.resolve::<ConfigurationRegistry>().await;
    let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

    verifier
        .handle(
            &common::user_token(json!({})),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    http.assert_sent(|request| request.url().contains("/cdn-cgi/access/certs"));
    http.assert_not_sent(|request| request.url().contains("/cdn-cgi/access/get-identity"));
}

#[laravel::test(app = common::create)]
async fn fails_closed_when_identity_enrichment_is_unavailable(app: Application) {
    let _certs = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        common::jwks(true),
    );

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

    let verified = verifier
        .handle(
            &common::user_token(json!({ "identity_nonce": "nonce-failure-case" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    let Principal::User(principal) = verified.principal.clone() else {
        panic!("expected user principal");
    };

    let _identity_http = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity",
        client::response().status(500).body("nope"),
    );

    let enricher = EnrichCloudflareAccessIdentity::new(
        registry.clone().into(),
        laravel::http::client::Client::new(),
    );

    let error = enricher.handle(&principal, &verified).await.unwrap_err();
    assert_eq!(error.reason_code(), "identity_unavailable");
}

#[laravel::test(app = common::create)]
async fn soft_identity_helpers_do_not_throw_when_enrichment_fails(app: Application) {
    let _certs = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        common::jwks(true),
    );

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

    let verified = verifier
        .handle(
            &common::user_token(json!({ "identity_nonce": "nonce-soft" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    app.swap(EnrichCloudflareAccessIdentity::new(
        registry.clone().into(),
        laravel::http::client::Client::new(),
    ));

    let _identity_http = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/get-identity",
        client::response().status(500).body("nope"),
    );

    laravel::context::add_hidden(
        laravel_cloudflare_zero_trust::middleware::CONTEXT_KEY,
        verified,
    );

    assert!(Access::try_identity().await.is_none());
    assert!(!Access::has_group("Finance-Team").await);
    assert!(Access::identity().await.is_err());
}

#[laravel::test]
async fn respects_disabled_identity_enrichment_flags() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.identity_enabled = false;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = fake_certs_and_identity();
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

        let verified = verifier
            .handle(
                &common::user_token(json!({ "identity_nonce": "nonce-disabled" })),
                registry.account_for_application("internal-api").unwrap(),
                registry.application("internal-api").unwrap(),
            )
            .await
            .unwrap();

        laravel::context::add_hidden(
            laravel_cloudflare_zero_trust::middleware::CONTEXT_KEY,
            verified,
        );

        assert!(Access::try_identity().await.is_none());
        assert!(Access::identity().await.is_err());
    })
    .await;
}

#[laravel::test]
async fn respects_per_application_identity_disabled_flag() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package
                .accounts
                .get_mut("acme")
                .unwrap()
                .application("internal-api")
                .identity_enabled(false);
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = fake_certs_and_identity();
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let verifier = app.resolve::<VerifyCloudflareAccessToken>().await;

        let verified = verifier
            .handle(
                &common::user_token(json!({ "identity_nonce": "nonce-app-disabled" })),
                registry.account_for_application("internal-api").unwrap(),
                registry.application("internal-api").unwrap(),
            )
            .await
            .unwrap();

        laravel::context::add_hidden(
            laravel_cloudflare_zero_trust::middleware::CONTEXT_KEY,
            verified,
        );

        assert!(Access::try_identity().await.is_none());
        let _ = UserPrincipal::kind;
    })
    .await;
}
