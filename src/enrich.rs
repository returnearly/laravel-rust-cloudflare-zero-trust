use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::cache;
use laravel::http::client::Client;
use laravel::time::ToSpan;
use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::configuration::ConfigurationRegistry;
use crate::error::{CloudflareZeroTrustError, context_map, ctx_str};
use crate::events::IdentityEnriched;
use crate::identity::AccessIdentity;
use crate::jwt::VerifiedAccessToken;
use crate::principals::UserPrincipal;
use crate::time_util::unix_timestamp;

#[derive(Clone)]
pub struct EnrichCloudflareAccessIdentity {
    registry: Arc<ConfigurationRegistry>,
    http: Client,
}

impl EnrichCloudflareAccessIdentity {
    pub fn new(registry: Arc<ConfigurationRegistry>, http: Client) -> Self {
        Self { registry, http }
    }

    pub async fn handle(
        &self,
        principal: &UserPrincipal,
        token: &VerifiedAccessToken,
    ) -> Result<AccessIdentity, CloudflareZeroTrustError> {
        let application = self.registry.application(principal.application_name())?;
        let account = self
            .registry
            .account_for_application(principal.application_name())?;
        let config = &self.registry.config;

        if !config.identity_enabled || !application.identity_enabled {
            return Err(CloudflareZeroTrustError::identity_unavailable(
                "Identity enrichment is disabled for this application.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
                None,
            ));
        }

        let nonce = token
            .identity_nonce()
            .or_else(|| principal.identity_nonce())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let digest = Sha1::digest(token.token.as_bytes());
                hex::encode(digest)
            });

        let digest = Sha1::digest(format!("{}|{nonce}", account.issuer_value()).as_bytes());
        let cache_key = format!("cloudflare-zero-trust:identity:{}", hex::encode(digest));
        let ttl = (token.expires_at - unix_timestamp()).max(1) as u64;

        let cache = match &config.cache_store {
            Some(name) => cache::store(name).map_err(|error| {
                CloudflareZeroTrustError::identity_unavailable(
                    "Configured identity cache store is unavailable.",
                    context_map([("store", ctx_str(name.clone()))]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?,
            None => cache::manager().default_store().map_err(|error| {
                CloudflareZeroTrustError::identity_unavailable(
                    "Default identity cache store is unavailable.",
                    BTreeMap::new(),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?,
        };

        if let Some(cached) = cache.get::<Value>(&cache_key).await.map_err(|error| {
            CloudflareZeroTrustError::identity_unavailable(
                "Failed to read cached Cloudflare Access identity.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
                CloudflareZeroTrustError::source_message(error),
            )
        })? {
            return Ok(AccessIdentity::from_payload(cached));
        }

        let response = self
            .http
            .clone()
            .connect_timeout((config.identity_connect_timeout as i64).seconds())
            .timeout((config.identity_timeout as i64).seconds())
            .get(format!(
                "{}/cdn-cgi/access/get-identity",
                account.team_domain
            ))
            .accept_json()
            .header("Cookie", format!("CF_Authorization={}", token.token))
            .await
            .map_err(|error| {
                CloudflareZeroTrustError::identity_unavailable(
                    "Failed to fetch Cloudflare Access identity.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                    ]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;

        if !response.successful() {
            return Err(CloudflareZeroTrustError::identity_unavailable(
                "Cloudflare Access identity endpoint returned an error.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    ("status", Value::from(response.status().as_u16())),
                ]),
                None,
            ));
        }

        let payload = response.json::<Value>().map_err(|error| {
            CloudflareZeroTrustError::identity_unavailable(
                "Cloudflare Access identity endpoint returned a malformed response.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
                CloudflareZeroTrustError::source_message(error),
            )
        })?;

        cache
            .put(&cache_key, payload.clone(), (ttl as i64).seconds())
            .await
            .map_err(|error| {
                CloudflareZeroTrustError::identity_unavailable(
                    "Failed to cache Cloudflare Access identity.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                    ]),
                    CloudflareZeroTrustError::source_message(error),
                )
            })?;

        let _ = IdentityEnriched {
            account: account.name.clone(),
            application: application.name.clone(),
            subject: principal.subject().to_owned(),
        }
        .dispatch()
        .await;

        Ok(AccessIdentity::from_payload(payload))
    }
}
