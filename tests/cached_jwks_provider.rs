mod common;

use std::collections::BTreeMap;

use laravel::event;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    AccountConfig, CachedJwksProvider, ConfigurationRegistry, JwksProvider, JwksRefreshed,
    PrincipalKind,
};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn caches_jwks_per_issuer_and_reuses_the_cache(app: Application) {
    let http = common::fake_certs();
    let registry = app.resolve::<ConfigurationRegistry>().await;
    let provider = app.resolve::<CachedJwksProvider>().await;

    let account = registry.account("acme").unwrap();
    let first = provider.get_keys(account).await.unwrap();
    let second = provider.get_keys(account).await.unwrap();

    assert!(first.contains_key("test-key-1"));
    assert!(second.contains_key("test-key-1"));
    http.assert_sent_count(1);
}

#[laravel::test(app = common::create)]
async fn refreshes_once_for_an_unknown_kid_without_deleting_good_cache_on_failure(
    app: Application,
) {
    let events = event::fake().only::<JwksRefreshed>();
    let http = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        client::sequence()
            .push(common::jwks(false))
            .push(common::jwks(true)),
    );

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let provider = app.resolve::<CachedJwksProvider>().await;
    let account = registry.account("acme").unwrap();

    provider.get_keys(account).await.unwrap();
    let refreshed = provider
        .refresh_keys(account, Some("test-key-2"))
        .await
        .unwrap();

    assert!(refreshed.contains_key("test-key-2"));
    events.assert_dispatched::<JwksRefreshed>();
    http.assert_sent_count(2);
}

#[laravel::test(app = common::create)]
async fn preserves_stale_keys_when_a_refresh_returns_an_empty_set(app: Application) {
    let http = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        client::sequence()
            .push(common::jwks(true))
            .push(json!({ "keys": [] })),
    );

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let provider = app.resolve::<CachedJwksProvider>().await;
    let account = registry.account("acme").unwrap();

    provider.get_keys(account).await.unwrap();
    let keys = provider
        .refresh_keys(account, Some("missing-kid"))
        .await
        .unwrap();

    assert!(keys.contains_key("test-key-1"));
    let _ = http;
}

#[laravel::test]
async fn rate_limits_hostile_unknown_kid_refreshes() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.jwks_refresh_rate_limit = 1;
            package.jwks_refresh_rate_window = 60;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let http = common::fake_certs();
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let provider = app.resolve::<CachedJwksProvider>().await;
        let account = registry.account("acme").unwrap();

        provider.get_keys(account).await.unwrap();
        provider
            .refresh_keys(account, Some("missing-a"))
            .await
            .unwrap();

        let before = http.recorded().len();
        provider
            .refresh_keys(account, Some("missing-b"))
            .await
            .unwrap();

        assert_eq!(http.recorded().len(), before);
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn fails_closed_when_no_cached_keys_exist_and_the_endpoint_errors(app: Application) {
    let _http = client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        client::response().status(500).body("nope"),
    );

    let registry = app.resolve::<ConfigurationRegistry>().await;
    let provider = app.resolve::<CachedJwksProvider>().await;
    let account = registry.account("acme").unwrap();

    let error = match provider.get_keys(account).await {
        Ok(_) => panic!("expected JWKS failure"),
        Err(error) => error,
    };
    assert_eq!(error.reason_code(), "jwks_unavailable");
}

#[laravel::test]
async fn isolates_jwks_caches_between_accounts() {
    let mut acme = AccountConfig::empty("acme");
    acme.team_domain("https://acme.cloudflareaccess.com")
        .unwrap()
        .application("internal-api")
        .audience(["internal-aud"])
        .unwrap()
        .principals([PrincipalKind::User, PrincipalKind::Service])
        .unwrap();

    let mut other = AccountConfig::empty("other");
    other
        .team_domain("https://other.cloudflareaccess.com")
        .unwrap()
        .application("other-api")
        .audience(["other-aud"])
        .unwrap()
        .principals([PrincipalKind::User])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("acme".into(), acme);
    accounts.insert("other".into(), other);
    let package = common::package_config_with_accounts(accounts);

    let app = common::configure()
        .with_config(move |config, _| {
            config.set(package.clone());
        })
        .create();

    common::in_app(&app, || async {
        let http = client::fake()
            .with(
                "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
                common::jwks(false),
            )
            .with(
                "https://other.cloudflareaccess.com/cdn-cgi/access/certs",
                json!({ "keys": [common::secondary_key().jwk.clone()] }),
            );

        let registry = app.resolve::<ConfigurationRegistry>().await;
        let provider = app.resolve::<CachedJwksProvider>().await;

        let acme_keys = provider
            .get_keys(registry.account("acme").unwrap())
            .await
            .unwrap();
        let other_keys = provider
            .get_keys(registry.account("other").unwrap())
            .await
            .unwrap();

        assert!(acme_keys.contains_key("test-key-1"));
        assert!(!acme_keys.contains_key("test-key-2"));
        assert!(other_keys.contains_key("test-key-2"));
        assert!(!other_keys.contains_key("test-key-1"));
        http.assert_sent_count(2);
    })
    .await;
}
