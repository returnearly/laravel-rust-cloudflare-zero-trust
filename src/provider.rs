use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::client::Client;

use crate::configuration::{CloudflareZeroTrustConfig, ConfigurationRegistry};
use crate::enrich::EnrichCloudflareAccessIdentity;
use crate::jwks::{CachedJwksProvider, JwksProvider};
use crate::verify::VerifyCloudflareAccessToken;

/// Service provider that registers Cloudflare Zero Trust configuration and services.
pub struct CloudflareZeroTrustServiceProvider;

impl ServiceProvider for CloudflareZeroTrustServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        match CloudflareZeroTrustConfig::from_env(env) {
            Ok(package) => {
                config.set(package);
            }
            Err(_error) => {
                // Keep a default section so applications can still override in with_config,
                // then fail during boot when the registry is built.
                config.set(CloudflareZeroTrustConfig::default());
            }
        }
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|app| async move {
            let config = app.config().section::<CloudflareZeroTrustConfig>().clone();
            ConfigurationRegistry::from_config(config).map_err(|error| {
                laravel::abort_with(
                    500,
                    format!("Cloudflare Zero Trust configuration is invalid: {error}"),
                )
            })
        });

        app.singleton(|app| async move {
            let registry = app.resolve::<ConfigurationRegistry>().await?;
            Ok(CachedJwksProvider::new(registry, Client::new()))
        });

        app.singleton_as(|app| async move {
            let provider = app.resolve::<CachedJwksProvider>().await?;
            Ok(provider as Arc<dyn JwksProvider>)
        });

        app.singleton(|app| async move {
            let registry = app.resolve::<ConfigurationRegistry>().await?;
            let jwks = app.resolve::<dyn JwksProvider>().await?;
            Ok(VerifyCloudflareAccessToken::new(jwks, registry))
        });

        app.singleton(|app| async move {
            let registry = app.resolve::<ConfigurationRegistry>().await?;
            Ok(EnrichCloudflareAccessIdentity::new(registry, Client::new()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        // Fail fast on invalid nested account/application configuration.
        let _ = app.resolve::<ConfigurationRegistry>().await?;
        Ok(())
    }
}
