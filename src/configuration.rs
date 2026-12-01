use std::collections::BTreeMap;
use std::str::FromStr;

use laravel::config::Env;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::enums::PrincipalKind;
use crate::error::{CloudflareZeroTrustError, context_map, ctx_str};

/// Package configuration registered by [`crate::CloudflareZeroTrustServiceProvider`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudflareZeroTrustConfig {
    pub enabled: bool,
    pub header: String,
    pub guard: String,
    pub clock_leeway: u64,
    pub cache_store: Option<String>,
    pub jwks_cache_ttl: u64,
    pub jwks_connect_timeout: f64,
    pub jwks_timeout: f64,
    pub jwks_refresh_rate_limit: u64,
    pub jwks_refresh_rate_window: u64,
    pub identity_enabled: bool,
    pub identity_connect_timeout: f64,
    pub identity_timeout: f64,
    pub accounts: BTreeMap<String, AccountConfig>,
}

impl Default for CloudflareZeroTrustConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            header: "Cf-Access-Jwt-Assertion".into(),
            guard: "cloudflare".into(),
            clock_leeway: 30,
            cache_store: None,
            jwks_cache_ttl: 3600,
            jwks_connect_timeout: 2.0,
            jwks_timeout: 5.0,
            jwks_refresh_rate_limit: 10,
            jwks_refresh_rate_window: 60,
            identity_enabled: true,
            identity_connect_timeout: 2.0,
            identity_timeout: 5.0,
            accounts: BTreeMap::new(),
        }
    }
}

impl CloudflareZeroTrustConfig {
    pub fn from_env(env: &Env) -> Result<Self, CloudflareZeroTrustError> {
        let mut config = Self::default();

        if let Some(enabled) = env.get::<bool>("CLOUDFLARE_ZERO_TRUST_ENABLED") {
            config.enabled = enabled;
        }
        if let Some(guard) = env.get::<String>("CLOUDFLARE_ZERO_TRUST_GUARD")
            && !guard.is_empty()
        {
            config.guard = guard;
        }
        if let Some(leeway) = env.get::<u64>("CLOUDFLARE_ZERO_TRUST_CLOCK_LEEWAY") {
            config.clock_leeway = leeway;
        }
        if let Some(store) = env.get::<String>("CLOUDFLARE_ZERO_TRUST_CACHE_STORE")
            && !store.is_empty()
        {
            config.cache_store = Some(store);
        }
        if let Some(ttl) = env.get::<u64>("CLOUDFLARE_ZERO_TRUST_JWKS_CACHE_TTL") {
            config.jwks_cache_ttl = ttl;
        }
        if let Some(timeout) = env.get::<f64>("CLOUDFLARE_ZERO_TRUST_JWKS_CONNECT_TIMEOUT") {
            config.jwks_connect_timeout = timeout;
        }
        if let Some(timeout) = env.get::<f64>("CLOUDFLARE_ZERO_TRUST_JWKS_TIMEOUT") {
            config.jwks_timeout = timeout;
        }
        if let Some(limit) = env.get::<u64>("CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_LIMIT") {
            config.jwks_refresh_rate_limit = limit;
        }
        if let Some(window) = env.get::<u64>("CLOUDFLARE_ZERO_TRUST_JWKS_REFRESH_RATE_WINDOW") {
            config.jwks_refresh_rate_window = window;
        }
        if let Some(enabled) = env.get::<bool>("CLOUDFLARE_ZERO_TRUST_IDENTITY_ENABLED") {
            config.identity_enabled = enabled;
        }
        if let Some(timeout) = env.get::<f64>("CLOUDFLARE_ZERO_TRUST_IDENTITY_CONNECT_TIMEOUT") {
            config.identity_connect_timeout = timeout;
        }
        if let Some(timeout) = env.get::<f64>("CLOUDFLARE_ZERO_TRUST_IDENTITY_TIMEOUT") {
            config.identity_timeout = timeout;
        }

        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), CloudflareZeroTrustError> {
        if self.jwks_cache_ttl < 1 {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                "jwks.cache_ttl must be at least 1 second.",
                BTreeMap::new(),
            ));
        }
        if self.jwks_connect_timeout <= 0.0 || self.jwks_timeout <= 0.0 {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                "JWKS timeouts must be greater than zero.",
                BTreeMap::new(),
            ));
        }
        if self.jwks_refresh_rate_limit < 1 || self.jwks_refresh_rate_window < 1 {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                "JWKS refresh rate limit settings must be at least 1.",
                BTreeMap::new(),
            ));
        }
        if self.identity_connect_timeout <= 0.0 || self.identity_timeout <= 0.0 {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                "Identity timeouts must be greater than zero.",
                BTreeMap::new(),
            ));
        }
        if let Some(store) = &self.cache_store
            && store.is_empty()
        {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                "jwks.cache_store must be a non-empty string or null.",
                BTreeMap::new(),
            ));
        }

        self.assert_unique_application_names()?;
        Ok(())
    }

    fn assert_unique_application_names(&self) -> Result<(), CloudflareZeroTrustError> {
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();

        for (account_name, account) in &self.accounts {
            for application_name in account.applications.keys() {
                if let Some(existing) =
                    seen.insert(application_name.as_str(), account_name.as_str())
                {
                    return Err(CloudflareZeroTrustError::invalid_configuration(
                        format!(
                            "Application name [{application_name}] is defined more than once. Application names must be unique across accounts."
                        ),
                        context_map([
                            ("application", ctx_str(application_name.clone())),
                            ("accounts", serde_json::json!([existing, account_name])),
                        ]),
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn account_mut(&mut self, name: impl Into<String>) -> &mut AccountConfig {
        let name = name.into();
        self.accounts
            .entry(name.clone())
            .or_insert_with(|| AccountConfig::empty(name))
    }
}

/// One Cloudflare Zero Trust team / issuer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountConfig {
    pub name: String,
    pub team_domain: String,
    pub jwks_url: String,
    pub applications: BTreeMap<String, ApplicationConfig>,
}

impl AccountConfig {
    pub fn empty(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            team_domain: String::new(),
            jwks_url: String::new(),
            applications: BTreeMap::new(),
        }
    }

    pub fn team_domain(
        &mut self,
        value: impl AsRef<str>,
    ) -> Result<&mut Self, CloudflareZeroTrustError> {
        let team_domain = normalize_team_domain(value.as_ref()).ok_or_else(|| {
            CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Account [{}] requires a valid HTTPS team_domain.",
                    self.name
                ),
                context_map([("account", ctx_str(self.name.clone()))]),
            )
        })?;

        self.team_domain = team_domain.clone();
        if self.jwks_url.is_empty() {
            self.jwks_url = format!("{team_domain}/cdn-cgi/access/certs");
        }
        Ok(self)
    }

    pub fn issuer(
        &mut self,
        value: impl AsRef<str>,
    ) -> Result<&mut Self, CloudflareZeroTrustError> {
        self.team_domain(value)
    }

    pub fn jwks_url(
        &mut self,
        value: impl Into<String>,
    ) -> Result<&mut Self, CloudflareZeroTrustError> {
        let jwks_url = value.into().trim_end_matches('/').to_owned();
        if !jwks_url.starts_with("https://") || Url::parse(&jwks_url).is_err() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!("Account [{}] has an invalid JWKS URL.", self.name),
                context_map([
                    ("account", ctx_str(self.name.clone())),
                    ("jwks_url", ctx_str(jwks_url)),
                ]),
            ));
        }
        self.jwks_url = jwks_url;
        Ok(self)
    }

    pub fn application(&mut self, name: impl Into<String>) -> &mut ApplicationConfig {
        let name = name.into();
        let account_name = self.name.clone();
        self.applications
            .entry(name.clone())
            .or_insert_with(|| ApplicationConfig::empty(account_name, name))
    }

    pub fn issuer_value(&self) -> &str {
        &self.team_domain
    }

    pub fn validate(&self) -> Result<(), CloudflareZeroTrustError> {
        if normalize_team_domain(&self.team_domain).is_none() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Account [{}] requires a valid HTTPS team_domain.",
                    self.name
                ),
                context_map([("account", ctx_str(self.name.clone()))]),
            ));
        }
        if self.applications.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Account [{}] must define at least one application.",
                    self.name
                ),
                context_map([("account", ctx_str(self.name.clone()))]),
            ));
        }
        for application in self.applications.values() {
            application.validate()?;
        }
        Ok(())
    }
}

/// One Cloudflare Access application / AUD set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplicationConfig {
    pub account_name: String,
    pub name: String,
    pub audiences: Vec<String>,
    pub principals: Vec<PrincipalKind>,
    pub enabled: bool,
    pub identity_enabled: bool,
}

impl ApplicationConfig {
    pub fn empty(account_name: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            account_name: account_name.into(),
            name: name.into(),
            audiences: Vec::new(),
            principals: vec![PrincipalKind::User],
            enabled: true,
            identity_enabled: true,
        }
    }

    pub fn set_enabled(&mut self, enabled: bool) -> &mut Self {
        self.enabled = enabled;
        self
    }

    pub fn audience<I, S>(&mut self, audiences: I) -> Result<&mut Self, CloudflareZeroTrustError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audiences = audiences
            .into_iter()
            .map(Into::into)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .collect();

        if self.audiences.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Application [{}] must define at least one audience tag.",
                    self.name
                ),
                context_map([
                    ("account", ctx_str(self.account_name.clone())),
                    ("application", ctx_str(self.name.clone())),
                ]),
            ));
        }

        Ok(self)
    }

    pub fn principals<I>(&mut self, principals: I) -> Result<&mut Self, CloudflareZeroTrustError>
    where
        I: IntoIterator<Item = PrincipalKind>,
    {
        let mut kinds = Vec::new();
        for kind in principals {
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        if kinds.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Application [{}] must accept at least one principal type.",
                    self.name
                ),
                context_map([
                    ("account", ctx_str(self.account_name.clone())),
                    ("application", ctx_str(self.name.clone())),
                ]),
            ));
        }
        self.principals = kinds;
        Ok(self)
    }

    pub fn principals_from_strs<I, S>(
        &mut self,
        principals: I,
    ) -> Result<&mut Self, CloudflareZeroTrustError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut kinds = Vec::new();
        for principal in principals {
            let value = principal.as_ref().trim();
            if value.is_empty() {
                continue;
            }
            let kind = PrincipalKind::from_str(value).map_err(|_| {
                CloudflareZeroTrustError::invalid_configuration(
                    format!(
                        "Application [{}] has an unknown principal type [{value}].",
                        self.name
                    ),
                    context_map([
                        ("account", ctx_str(self.account_name.clone())),
                        ("application", ctx_str(self.name.clone())),
                        ("principal", ctx_str(value)),
                    ]),
                )
            })?;
            if !kinds.contains(&kind) {
                kinds.push(kind);
            }
        }
        self.principals(kinds)
    }

    pub fn identity_enabled(&mut self, enabled: bool) -> &mut Self {
        self.identity_enabled = enabled;
        self
    }

    pub fn allows_principal(&self, kind: PrincipalKind) -> bool {
        self.principals.contains(&kind)
    }

    pub fn validate(&self) -> Result<(), CloudflareZeroTrustError> {
        if self.audiences.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Application [{}] must define at least one audience tag.",
                    self.name
                ),
                context_map([
                    ("account", ctx_str(self.account_name.clone())),
                    ("application", ctx_str(self.name.clone())),
                ]),
            ));
        }
        if self.principals.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_configuration(
                format!(
                    "Application [{}] must accept at least one principal type.",
                    self.name
                ),
                context_map([
                    ("account", ctx_str(self.account_name.clone())),
                    ("application", ctx_str(self.name.clone())),
                ]),
            ));
        }
        Ok(())
    }
}

/// Eagerly validated view of package configuration used at runtime.
#[derive(Debug, Clone)]
pub struct ConfigurationRegistry {
    pub config: CloudflareZeroTrustConfig,
    applications_by_name: BTreeMap<String, ApplicationConfig>,
    accounts_by_application: BTreeMap<String, AccountConfig>,
}

impl ConfigurationRegistry {
    pub fn from_config(
        mut config: CloudflareZeroTrustConfig,
    ) -> Result<Self, CloudflareZeroTrustError> {
        for account in config.accounts.values_mut() {
            if account.team_domain.is_empty() {
                return Err(CloudflareZeroTrustError::invalid_configuration(
                    format!(
                        "Account [{}] requires a valid HTTPS team_domain.",
                        account.name
                    ),
                    context_map([("account", ctx_str(account.name.clone()))]),
                ));
            }
            account.team_domain = normalize_team_domain(&account.team_domain).ok_or_else(|| {
                CloudflareZeroTrustError::invalid_configuration(
                    format!(
                        "Account [{}] requires a valid HTTPS team_domain.",
                        account.name
                    ),
                    context_map([("account", ctx_str(account.name.clone()))]),
                )
            })?;
            if account.jwks_url.is_empty() {
                account.jwks_url = format!("{}/cdn-cgi/access/certs", account.team_domain);
            }
            account.validate()?;
        }

        config.validate()?;

        let mut applications_by_name = BTreeMap::new();
        let mut accounts_by_application = BTreeMap::new();

        for account in config.accounts.values() {
            for (application_name, application) in &account.applications {
                applications_by_name.insert(application_name.clone(), application.clone());
                accounts_by_application.insert(application_name.clone(), account.clone());
            }
        }

        Ok(Self {
            config,
            applications_by_name,
            accounts_by_application,
        })
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn header(&self) -> &str {
        &self.config.header
    }

    pub fn application(&self, name: &str) -> Result<&ApplicationConfig, CloudflareZeroTrustError> {
        self.applications_by_name.get(name).ok_or_else(|| {
            CloudflareZeroTrustError::invalid_configuration(
                format!("Unknown Cloudflare Access application [{name}]."),
                context_map([("application", ctx_str(name))]),
            )
        })
    }

    pub fn account_for_application(
        &self,
        application_name: &str,
    ) -> Result<&AccountConfig, CloudflareZeroTrustError> {
        self.accounts_by_application
            .get(application_name)
            .ok_or_else(|| {
                CloudflareZeroTrustError::invalid_configuration(
                    format!("Unknown Cloudflare Access application [{application_name}]."),
                    context_map([("application", ctx_str(application_name))]),
                )
            })
    }

    pub fn account(&self, name: &str) -> Result<&AccountConfig, CloudflareZeroTrustError> {
        self.config.accounts.get(name).ok_or_else(|| {
            CloudflareZeroTrustError::invalid_configuration(
                format!("Unknown Cloudflare Access account [{name}]."),
                context_map([("account", ctx_str(name))]),
            )
        })
    }

    pub fn applications(&self) -> &BTreeMap<String, ApplicationConfig> {
        &self.applications_by_name
    }
}

fn normalize_team_domain(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed.starts_with("http://") {
        return None;
    }

    let domain = if trimmed.starts_with("https://") {
        trimmed.trim_end_matches('/').to_owned()
    } else {
        format!("https://{}", trimmed.trim_end_matches('/'))
    };

    let parsed = Url::parse(&domain).ok()?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        return None;
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        // Url::parse("https://host") yields path "/"
        if parsed.path() != "/" {
            return None;
        }
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }

    Some(format!("https://{}", parsed.host_str()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_bare_team_names() {
        assert_eq!(
            normalize_team_domain("team.cloudflareaccess.com").as_deref(),
            Some("https://team.cloudflareaccess.com")
        );
    }

    #[test]
    fn rejects_http_team_domains() {
        assert!(normalize_team_domain("http://bad.cloudflareaccess.com").is_none());
    }
}
