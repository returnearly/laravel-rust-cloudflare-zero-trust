#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use laravel::foundation::ApplicationBuilder;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    AccountConfig, CloudflareZeroTrustConfig, CloudflareZeroTrustServiceProvider, PrincipalKind,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct TestKey {
    pub kid: String,
    pub encoding: EncodingKey,
    pub jwk: Value,
}

fn generate_key(kid: &str) -> TestKey {
    let mut rng = rand::thread_rng();
    let private = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
    let public = RsaPublicKey::from(&private);
    let pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode PKCS8 PEM");
    let encoding = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key");

    let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
    let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());

    TestKey {
        kid: kid.to_owned(),
        encoding,
        jwk: json!({
            "kty": "RSA",
            "kid": kid,
            "use": "sig",
            "alg": "RS256",
            "n": n,
            "e": e,
        }),
    }
}

pub fn primary_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| generate_key("test-key-1"))
}

pub fn secondary_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| generate_key("test-key-2"))
}

pub fn jwks(include_secondary: bool) -> Value {
    let mut keys = vec![primary_key().jwk.clone()];
    if include_secondary {
        keys.push(secondary_key().jwk.clone());
    }
    json!({ "keys": keys })
}

pub fn sign_claims(claims: Value, key: Option<&TestKey>) -> String {
    let key = key.unwrap_or_else(|| primary_key());
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(key.kid.clone());
    encode(&header, &claims, &key.encoding).expect("sign JWT")
}

pub fn user_token(overrides: Value) -> String {
    let now = laravel::now().timestamp().as_second();
    let mut claims = json!({
        "aud": ["internal-aud"],
        "email": "user@example.com",
        "exp": now + 3600,
        "iat": now,
        "nbf": now,
        "iss": "https://acme.cloudflareaccess.com",
        "type": "app",
        "identity_nonce": "nonce-123",
        "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
        "country": "US",
    });

    if let Some(object) = overrides.as_object() {
        let target = claims.as_object_mut().unwrap();
        for (key, value) in object {
            target.insert(key.clone(), value.clone());
        }
    }

    sign_claims(claims, None)
}

pub fn service_token(overrides: Value) -> String {
    let now = laravel::now().timestamp().as_second();
    let mut claims = json!({
        "type": "app",
        "aud": ["internal-aud"],
        "exp": now + 3600,
        "iss": "https://acme.cloudflareaccess.com",
        "common_name": "service-client-id.access",
        "iat": now,
        "sub": "",
    });

    if let Some(object) = overrides.as_object() {
        let target = claims.as_object_mut().unwrap();
        for (key, value) in object {
            target.insert(key.clone(), value.clone());
        }
    }

    sign_claims(claims, None)
}

pub fn default_package_config() -> CloudflareZeroTrustConfig {
    let mut config = CloudflareZeroTrustConfig::default();
    let mut account = AccountConfig::empty("acme");
    account
        .team_domain("https://acme.cloudflareaccess.com")
        .expect("team domain");

    {
        let application = account.application("internal-api");
        application
            .audience(["internal-aud"])
            .expect("audience")
            .principals([PrincipalKind::User, PrincipalKind::Service])
            .expect("principals");
    }
    {
        let application = account.application("horizon");
        application
            .audience(["horizon-aud"])
            .expect("audience")
            .principals([PrincipalKind::User])
            .expect("principals");
    }

    config.accounts.insert("acme".into(), account);
    config
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CloudflareZeroTrustServiceProvider);
        })
        .with_config(|config, _| {
            config.set(default_package_config());
        })
}

pub fn create() -> Application {
    configure().create()
}

pub fn fake_certs() -> client::HttpFake {
    client::fake().with(
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs",
        jwks(true),
    )
}

/// Run work inside the application's context so `client::fake()` and service
/// resolution see the current app (needed when a test builds the app manually).
pub async fn in_app<F, Fut, T>(app: &Application, work: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    app.scope(async move || work().await).await
}

pub fn package_config_with_accounts(
    accounts: BTreeMap<String, AccountConfig>,
) -> CloudflareZeroTrustConfig {
    CloudflareZeroTrustConfig {
        accounts,
        ..CloudflareZeroTrustConfig::default()
    }
}

pub type SharedKeys = Arc<TestKey>;
