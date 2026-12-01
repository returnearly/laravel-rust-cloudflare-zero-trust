use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jsonwebtoken::DecodingKey;
use jsonwebtoken::jwk::JwkSet;
use laravel::cache::{self, LockTimeout, Repository};
use laravel::http::client::Client;
use laravel::time::ToSpan;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::configuration::{AccountConfig, ConfigurationRegistry};
use crate::error::{CloudflareZeroTrustError, context_map, ctx_str};
use crate::events::{JwksRefreshFailed, JwksRefreshed};

type KeyMap = BTreeMap<String, DecodingKey>;
type KeysFuture<'a> =
    Pin<Box<dyn Future<Output = Result<KeyMap, CloudflareZeroTrustError>> + Send + 'a>>;

/// Provides RSA decoding keys for a Cloudflare Access issuer.
pub trait JwksProvider: Send + Sync {
    fn get_keys<'a>(&'a self, account: &'a AccountConfig) -> KeysFuture<'a>;

    fn refresh_keys<'a>(
        &'a self,
        account: &'a AccountConfig,
        kid: Option<&'a str>,
    ) -> KeysFuture<'a>;
}

#[derive(Clone)]
pub struct CachedJwksProvider {
    registry: Arc<ConfigurationRegistry>,
    http: Client,
}

impl CachedJwksProvider {
    pub fn new(registry: Arc<ConfigurationRegistry>, http: Client) -> Self {
        Self { registry, http }
    }

    async fn cache(&self) -> Result<Repository, CloudflareZeroTrustError> {
        match &self.registry.config.cache_store {
            Some(name) => cache::store(name).map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Configured JWKS cache store is unavailable.",
                    context_map([("store", ctx_str(name.clone()))]),
                    CloudflareZeroTrustError::source_message(error),
                )
            }),
            None => cache::manager().default_store().map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Default JWKS cache store is unavailable.",
                    BTreeMap::new(),
                    CloudflareZeroTrustError::source_message(error),
                )
            }),
        }
    }

    fn cache_key(account: &AccountConfig) -> String {
        let digest = Sha1::digest(account.issuer_value().as_bytes());
        format!("cloudflare-zero-trust:jwks:{}", hex::encode(digest))
    }

    async fn cached_raw_keys(
        &self,
        account: &AccountConfig,
    ) -> Result<Option<Vec<Value>>, CloudflareZeroTrustError> {
        let cache = self.cache().await?;
        let cached: Option<CachedJwks> =
            cache
                .get(&Self::cache_key(account))
                .await
                .map_err(|error| {
                    CloudflareZeroTrustError::jwks_unavailable(
                        "Failed to read cached Cloudflare JWKS.",
                        context_map([
                            ("account", ctx_str(account.name.clone())),
                            ("issuer", ctx_str(account.issuer_value())),
                        ]),
                        CloudflareZeroTrustError::source_message(error),
                    )
                })?;

        Ok(cached.and_then(|value| {
            if value.keys.is_empty() {
                None
            } else {
                Some(value.keys)
            }
        }))
    }

    async fn get_keys_inner(
        &self,
        account: &AccountConfig,
    ) -> Result<BTreeMap<String, DecodingKey>, CloudflareZeroTrustError> {
        if let Some(keys) = self.cached_raw_keys(account).await? {
            return self.parse_key_set(&keys, account);
        }

        self.refresh_keys_inner(account, None).await
    }

    async fn refresh_keys_inner(
        &self,
        account: &AccountConfig,
        kid: Option<&str>,
    ) -> Result<BTreeMap<String, DecodingKey>, CloudflareZeroTrustError> {
        let cache = self.cache().await?;
        let config = &self.registry.config;
        let cache_key = Self::cache_key(account);
        let lock_key = format!("{cache_key}:lock");
        let rate_key = format!("{cache_key}:refresh-rate");

        if let Some(kid) = kid
            && !self
                .allow_refresh(
                    &cache,
                    &rate_key,
                    config.jwks_refresh_rate_limit,
                    config.jwks_refresh_rate_window,
                )
                .await?
        {
            if let Some(keys) = self.cached_raw_keys(account).await? {
                return self.parse_key_set(&keys, account);
            }

            return Err(CloudflareZeroTrustError::jwks_unavailable(
                "JWKS refresh rate limit exceeded and no cached keys are available.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("issuer", ctx_str(account.issuer_value())),
                    ("kid", ctx_str(kid)),
                ]),
                None,
            ));
        }

        let lock = cache.lock(&lock_key, 10.seconds());
        let mut acquired = false;

        let result = async {
            match lock.block(5.seconds()).await {
                Ok(()) => {
                    acquired = true;
                }
                Err(error) if error.is::<LockTimeout>() => {
                    if let Some(keys) = self.cached_raw_keys(account).await? {
                        return self.parse_key_set(&keys, account);
                    }

                    let _ = JwksRefreshFailed {
                        account: account.name.clone(),
                        issuer: account.issuer_value().to_owned(),
                        kid: kid.map(str::to_owned),
                        reason: "lock_timeout".into(),
                    }
                    .dispatch()
                    .await;

                    return Err(CloudflareZeroTrustError::jwks_unavailable(
                        "Unable to refresh Cloudflare JWKS due to a lock timeout.",
                        context_map([
                            ("account", ctx_str(account.name.clone())),
                            ("issuer", ctx_str(account.issuer_value())),
                        ]),
                        CloudflareZeroTrustError::source_message(error),
                    ));
                }
                Err(error) => {
                    return Err(CloudflareZeroTrustError::jwks_unavailable(
                        "Unable to acquire Cloudflare JWKS cache lock.",
                        context_map([
                            ("account", ctx_str(account.name.clone())),
                            ("issuer", ctx_str(account.issuer_value())),
                        ]),
                        CloudflareZeroTrustError::source_message(error),
                    ));
                }
            }

            if let Some(kid) = kid
                && let Some(keys) = self.cached_raw_keys(account).await?
                && jwks_contains_kid(&keys, kid)
            {
                return self.parse_key_set(&keys, account);
            }

            let payload = self.fetch_jwks(account).await?;
            let keys = payload
                .get("keys")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            if keys.is_empty() {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS response did not contain signing keys.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    None,
                ));
            }

            self.assert_valid_jwks(&keys, account)?;

            cache
                .put(
                    &cache_key,
                    CachedJwks { keys: keys.clone() },
                    (config.jwks_cache_ttl as i64).seconds(),
                )
                .await
                .map_err(|error| {
                    CloudflareZeroTrustError::jwks_unavailable(
                        "Failed to cache Cloudflare JWKS.",
                        context_map([
                            ("account", ctx_str(account.name.clone())),
                            ("issuer", ctx_str(account.issuer_value())),
                        ]),
                        CloudflareZeroTrustError::source_message(error),
                    )
                })?;

            let _ = JwksRefreshed {
                account: account.name.clone(),
                issuer: account.issuer_value().to_owned(),
                kid: kid.map(str::to_owned),
                key_count: keys.len(),
            }
            .dispatch()
            .await;

            self.parse_key_set(&keys, account)
        }
        .await;

        if acquired {
            let _ = lock.release().await;
        }

        match result {
            Ok(keys) => Ok(keys),
            Err(error) => {
                if let Some(keys) = self.cached_raw_keys(account).await? {
                    return self.parse_key_set(&keys, account);
                }

                let _ = JwksRefreshFailed {
                    account: account.name.clone(),
                    issuer: account.issuer_value().to_owned(),
                    kid: kid.map(str::to_owned),
                    reason: error.reason_code().to_owned(),
                }
                .dispatch()
                .await;

                Err(error)
            }
        }
    }

    async fn fetch_jwks(&self, account: &AccountConfig) -> Result<Value, CloudflareZeroTrustError> {
        let config = &self.registry.config;
        let response = self
            .http
            .clone()
            .connect_timeout((config.jwks_connect_timeout as i64).seconds())
            .timeout((config.jwks_timeout as i64).seconds())
            .get(&account.jwks_url)
            .accept_json()
            .await
            .map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Failed to fetch Cloudflare JWKS.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;

        if !response.successful() {
            return Err(CloudflareZeroTrustError::jwks_unavailable(
                "Cloudflare JWKS endpoint returned an error response.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("issuer", ctx_str(account.issuer_value())),
                    ("status", Value::from(response.status().as_u16())),
                ]),
                None,
            ));
        }

        response.json::<Value>().map_err(|error| {
            CloudflareZeroTrustError::jwks_unavailable(
                "Cloudflare JWKS endpoint returned a malformed response.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("issuer", ctx_str(account.issuer_value())),
                ]),
                CloudflareZeroTrustError::source_message(error),
            )
        })
    }

    fn parse_key_set(
        &self,
        keys: &[Value],
        account: &AccountConfig,
    ) -> Result<BTreeMap<String, DecodingKey>, CloudflareZeroTrustError> {
        let set: JwkSet =
            serde_json::from_value(serde_json::json!({ "keys": keys })).map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Unable to parse Cloudflare JWKS keys.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;

        let mut parsed = BTreeMap::new();
        for jwk in set.keys {
            let kid = jwk.common.key_id.clone().ok_or_else(|| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a key without a kid.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    None,
                )
            })?;

            let key = DecodingKey::from_jwk(&jwk).map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Unable to parse Cloudflare JWKS keys.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                        ("kid", ctx_str(kid.clone())),
                    ]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;

            parsed.insert(kid, key);
        }

        if parsed.is_empty() {
            return Err(CloudflareZeroTrustError::jwks_unavailable(
                "Parsed Cloudflare JWKS key set was empty.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("issuer", ctx_str(account.issuer_value())),
                ]),
                None,
            ));
        }

        Ok(parsed)
    }

    fn assert_valid_jwks(
        &self,
        keys: &[Value],
        account: &AccountConfig,
    ) -> Result<(), CloudflareZeroTrustError> {
        for key in keys {
            let Some(object) = key.as_object() else {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a malformed key.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    None,
                ));
            };

            let kid = object.get("kid").and_then(Value::as_str);
            let kty = object.get("kty").and_then(Value::as_str);
            let alg = object.get("alg").and_then(Value::as_str);
            let use_value = object.get("use").and_then(Value::as_str);

            if kty != Some("RSA") {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a non-RSA key.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                        ("kid", ctx_str(kid.unwrap_or_default())),
                    ]),
                    None,
                ));
            }

            if let Some(alg) = alg
                && alg != "RS256"
            {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a non-RS256 key.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                        ("kid", ctx_str(kid.unwrap_or_default())),
                    ]),
                    None,
                ));
            }

            if let Some(use_value) = use_value
                && use_value != "sig"
            {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a non-signing key.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                        ("kid", ctx_str(kid.unwrap_or_default())),
                    ]),
                    None,
                ));
            }

            if kid.map(str::is_empty).unwrap_or(true) {
                return Err(CloudflareZeroTrustError::jwks_unavailable(
                    "Cloudflare JWKS contained a key without a kid.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("issuer", ctx_str(account.issuer_value())),
                    ]),
                    None,
                ));
            }
        }

        Ok(())
    }

    async fn allow_refresh(
        &self,
        cache: &Repository,
        rate_key: &str,
        limit: u64,
        window: u64,
    ) -> Result<bool, CloudflareZeroTrustError> {
        let count: Option<u64> = cache.get(rate_key).await.map_err(|error| {
            CloudflareZeroTrustError::jwks_unavailable(
                "Failed to read JWKS refresh rate limit.",
                BTreeMap::new(),
                CloudflareZeroTrustError::source_message(error),
            )
        })?;

        let count = count.unwrap_or(0);
        if count >= limit {
            return Ok(false);
        }

        if count == 0 {
            cache
                .put(rate_key, 1_u64, (window as i64).seconds())
                .await
                .map_err(|error| {
                    CloudflareZeroTrustError::jwks_unavailable(
                        "Failed to write JWKS refresh rate limit.",
                        BTreeMap::new(),
                        CloudflareZeroTrustError::source_message(error),
                    )
                })?;
        } else {
            cache.increment(rate_key, 1).await.map_err(|error| {
                CloudflareZeroTrustError::jwks_unavailable(
                    "Failed to increment JWKS refresh rate limit.",
                    BTreeMap::new(),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;
        }

        Ok(true)
    }
}

impl JwksProvider for CachedJwksProvider {
    fn get_keys<'a>(&'a self, account: &'a AccountConfig) -> KeysFuture<'a> {
        Box::pin(self.get_keys_inner(account))
    }

    fn refresh_keys<'a>(
        &'a self,
        account: &'a AccountConfig,
        kid: Option<&'a str>,
    ) -> KeysFuture<'a> {
        Box::pin(self.refresh_keys_inner(account, kid))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedJwks {
    keys: Vec<Value>,
}

fn jwks_contains_kid(keys: &[Value], kid: &str) -> bool {
    keys.iter().any(|key| {
        key.get("kid")
            .and_then(Value::as_str)
            .is_some_and(|value| value == kid)
    })
}
