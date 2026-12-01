mod common;

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jsonwebtoken::DecodingKey;
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    AccountConfig, CloudflareZeroTrustConfig, ConfigurationRegistry, JwksProvider, Principal,
    PrincipalKind, ServicePrincipal, UserPrincipal, VerifyCloudflareAccessToken,
};
use serde_json::json;

struct StaticJwks {
    keys: BTreeMap<String, DecodingKey>,
}

impl JwksProvider for StaticJwks {
    fn get_keys<'a>(
        &'a self,
        _account: &'a AccountConfig,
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
        Box::pin(async { Ok(self.keys.clone()) })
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

async fn verifier(app: &Application) -> Arc<VerifyCloudflareAccessToken> {
    app.resolve::<VerifyCloudflareAccessToken>().await.into()
}

#[laravel::test(app = common::create)]
async fn verifies_a_user_access_token(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let verified = verifier
        .handle(
            common::user_token(json!({})),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    match verified.principal {
        Principal::User(user) => {
            assert_eq!(user.email(), "user@example.com");
            assert_eq!(user.application_name(), "internal-api");
        }
        Principal::Service(_) => panic!("expected user principal"),
    }
}

#[laravel::test(app = common::create)]
async fn verifies_a_service_access_token(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let verified = verifier
        .handle(
            common::service_token(json!({})),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    match verified.principal {
        Principal::Service(service) => {
            assert_eq!(service.common_name(), "service-client-id.access");
        }
        Principal::User(_) => panic!("expected service principal"),
    }
}

#[laravel::test(app = common::create)]
async fn rejects_tokens_with_the_wrong_audience_for_horizon(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let error = verifier
        .handle(
            common::user_token(json!({})),
            registry.account_for_application("horizon").unwrap(),
            registry.application("horizon").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_audience");
}

#[laravel::test(app = common::create)]
async fn rejects_algorithm_confusion_attempts(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let original = common::user_token(json!({}));
    let parts: Vec<&str> = original.split('.').collect();
    let header = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        br#"{"alg":"none","kid":"test-key-1","typ":"JWT"}"#,
    );
    let token = format!("{}.{}.{}", header, parts[1], parts[2]);

    let error = verifier
        .handle(
            &token,
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_algorithm");
}

#[laravel::test(app = common::create)]
async fn rejects_expired_tokens(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;
    let now = laravel::now().timestamp().as_second();

    let error = verifier
        .handle(
            common::user_token(json!({ "exp": now - 120, "iat": now - 200 })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_signature_or_claims");
}

#[laravel::test(app = common::create)]
async fn rejects_invalid_signatures(app: Application) {
    let _http = common::fake_certs();
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let jwk = common::primary_key().jwk.clone();
    let key = DecodingKey::from_jwk(&serde_json::from_value(jwk).unwrap()).unwrap();
    let mut keys = BTreeMap::new();
    keys.insert("test-key-1".into(), key);

    let verifier =
        VerifyCloudflareAccessToken::new(Arc::new(StaticJwks { keys }), registry.clone().into());

    // Sign with the secondary private key while advertising the primary kid so
    // verification reaches the signature check against the wrong RSA key.
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(common::primary_key().kid.clone());
    let now = laravel::now().timestamp().as_second();
    let token = jsonwebtoken::encode(
        &header,
        &json!({
            "aud": ["internal-aud"],
            "email": "user@example.com",
            "exp": now + 3600,
            "iat": now,
            "iss": "https://acme.cloudflareaccess.com",
            "type": "app",
            "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
        }),
        &common::secondary_key().encoding,
    )
    .unwrap();

    let error = verifier
        .handle(
            &token,
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_signature_or_claims");
}

#[laravel::test(app = common::create)]
async fn rejects_service_tokens_on_user_only_applications(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let error = verifier
        .handle(
            common::service_token(json!({ "aud": ["horizon-aud"] })),
            registry.account_for_application("horizon").unwrap(),
            registry.application("horizon").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "disallowed_principal");
}

#[laravel::test(app = common::create)]
async fn does_not_classify_tokens_by_unverified_email_presence(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let verified = verifier
        .handle(
            common::service_token(json!({ "email": "spoof@example.com" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    assert!(matches!(verified.principal, Principal::Service(_)));
    let _ = (UserPrincipal::kind, ServicePrincipal::kind);
}

#[laravel::test(app = common::create)]
async fn rejects_wrong_issuer_even_with_a_valid_signature(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let error = verifier
        .handle(
            common::user_token(json!({ "iss": "https://attacker.cloudflareaccess.com" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_issuer");
}

#[laravel::test(app = common::create)]
async fn accepts_audience_claim_as_a_string(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let verified = verifier
        .handle(
            common::user_token(json!({ "aud": "internal-aud" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(verified.principal.audiences(), &["internal-aud".to_owned()]);
}

#[laravel::test]
async fn accepts_tokens_within_the_configured_clock_leeway() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.clock_leeway = 60;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();
        let verifier = verifier(&app).await;
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let now = laravel::now().timestamp().as_second();

        let verified = verifier
            .handle(
                common::user_token(json!({
                    "exp": now - 30,
                    "iat": now - 120,
                    "nbf": now - 120,
                })),
                registry.account_for_application("internal-api").unwrap(),
                registry.application("internal-api").unwrap(),
            )
            .await
            .unwrap();

        assert!(matches!(verified.principal, Principal::User(_)));
    })
    .await;
}

#[laravel::test]
async fn rejects_tokens_beyond_the_configured_clock_leeway() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.clock_leeway = 10;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();
        let verifier = verifier(&app).await;
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let now = laravel::now().timestamp().as_second();

        let error = verifier
            .handle(
                common::user_token(json!({
                    "exp": now - 30,
                    "iat": now - 120,
                    "nbf": now - 120,
                })),
                registry.account_for_application("internal-api").unwrap(),
                registry.application("internal-api").unwrap(),
            )
            .await
            .unwrap_err();

        assert_eq!(error.reason_code(), "invalid_signature_or_claims");
    })
    .await;
}

#[laravel::test]
async fn rejects_tokens_with_a_future_nbf_beyond_leeway() {
    let app = common::configure()
        .with_config(|config, _| {
            let mut package = common::default_package_config();
            package.clock_leeway = 5;
            config.set(package);
        })
        .create();

    common::in_app(&app, || async {
        let _http = common::fake_certs();
        let verifier = verifier(&app).await;
        let registry = app.resolve::<ConfigurationRegistry>().await;
        let now = laravel::now().timestamp().as_second();

        let error = verifier
            .handle(
                common::user_token(json!({
                    "nbf": now + 60,
                    "iat": now,
                    "exp": now + 3600,
                })),
                registry.account_for_application("internal-api").unwrap(),
                registry.application("internal-api").unwrap(),
            )
            .await
            .unwrap_err();

        assert_eq!(error.reason_code(), "invalid_signature_or_claims");
    })
    .await;
}

#[laravel::test(app = common::create)]
async fn rejects_tokens_missing_type_app(app: Application) {
    let _http = common::fake_certs();
    let verifier = verifier(&app).await;
    let registry = app.resolve::<ConfigurationRegistry>().await;

    let error = verifier
        .handle(
            common::user_token(json!({ "type": "invalid" })),
            registry.account_for_application("internal-api").unwrap(),
            registry.application("internal-api").unwrap(),
        )
        .await
        .unwrap_err();

    assert_eq!(error.reason_code(), "invalid_type");
}

#[allow(dead_code)]
fn _assert_principal_kind(_: PrincipalKind) {}

#[allow(dead_code)]
fn _assert_config(_: CloudflareZeroTrustConfig) {}
