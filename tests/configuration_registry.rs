mod common;

use std::collections::BTreeMap;

use laravel::testing::prelude::*;
use laravel_cloudflare_zero_trust::{
    AccountConfig, CloudflareZeroTrustConfig, ConfigurationRegistry, PrincipalKind,
};

fn bare_config(accounts: BTreeMap<String, AccountConfig>) -> CloudflareZeroTrustConfig {
    CloudflareZeroTrustConfig {
        accounts,
        ..CloudflareZeroTrustConfig::default()
    }
}

#[laravel::test(app = common::create)]
async fn parses_multiple_accounts_and_applications(app: Application) {
    let registry = app.resolve::<ConfigurationRegistry>().await;

    assert_eq!(
        registry.application("internal-api").unwrap().audiences,
        vec!["internal-aud".to_owned()]
    );
    assert_eq!(
        registry.application("horizon").unwrap().audiences,
        vec!["horizon-aud".to_owned()]
    );
    assert_eq!(
        registry.account_for_application("horizon").unwrap().name,
        "acme"
    );
    assert_eq!(
        registry
            .account_for_application("internal-api")
            .unwrap()
            .issuer_value(),
        "https://acme.cloudflareaccess.com"
    );
    assert_eq!(
        registry
            .account_for_application("internal-api")
            .unwrap()
            .jwks_url,
        "https://acme.cloudflareaccess.com/cdn-cgi/access/certs"
    );
}

#[laravel::test]
async fn rejects_duplicate_application_names_across_accounts() {
    let mut one = AccountConfig::empty("one");
    one.team_domain("https://one.cloudflareaccess.com")
        .unwrap()
        .application("shared")
        .audience(["a"])
        .unwrap();

    let mut two = AccountConfig::empty("two");
    two.team_domain("https://two.cloudflareaccess.com")
        .unwrap()
        .application("shared")
        .audience(["b"])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("one".into(), one);
    accounts.insert("two".into(), two);

    assert!(ConfigurationRegistry::from_config(bare_config(accounts)).is_err());
}

#[laravel::test]
async fn rejects_http_team_domains_and_empty_audiences() {
    let mut bad = AccountConfig::empty("bad");
    assert!(bad.team_domain("http://bad.cloudflareaccess.com").is_err());

    let mut ok = AccountConfig::empty("ok");
    ok.team_domain("https://ok.cloudflareaccess.com").unwrap();
    assert!(
        ok.application("app")
            .audience::<[&str; 0], &str>([])
            .is_err()
    );
}

#[laravel::test]
async fn normalizes_bare_team_names_into_https_issuers() {
    let mut team = AccountConfig::empty("team");
    team.team_domain("team.cloudflareaccess.com")
        .unwrap()
        .application("app")
        .audience(["aud-1"])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("team".into(), team);

    let registry = ConfigurationRegistry::from_config(bare_config(accounts)).unwrap();
    assert_eq!(
        registry.account("team").unwrap().issuer_value(),
        "https://team.cloudflareaccess.com"
    );
}

#[laravel::test]
async fn defaults_principals_to_user_only() {
    let mut team = AccountConfig::empty("team");
    team.team_domain("https://team.cloudflareaccess.com")
        .unwrap()
        .application("app")
        .audience(["aud-1"])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("team".into(), team);

    let registry = ConfigurationRegistry::from_config(bare_config(accounts)).unwrap();
    let application = registry.application("app").unwrap();

    assert_eq!(application.principals, vec![PrincipalKind::User]);
    assert!(!application.allows_principal(PrincipalKind::Service));
    assert!(application.enabled);
}

#[laravel::test]
async fn accepts_principal_kind_enums_in_application_config() {
    let mut team = AccountConfig::empty("team");
    team.team_domain("https://team.cloudflareaccess.com")
        .unwrap()
        .application("app")
        .audience(["aud-1"])
        .unwrap()
        .principals([PrincipalKind::User, PrincipalKind::Service])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("team".into(), team);

    let registry = ConfigurationRegistry::from_config(bare_config(accounts)).unwrap();
    let application = registry.application("app").unwrap();

    assert_eq!(
        application.principals,
        vec![PrincipalKind::User, PrincipalKind::Service]
    );
    assert!(application.allows_principal(PrincipalKind::Service));
}

#[laravel::test]
async fn still_accepts_string_principal_names_for_compatibility() {
    let mut team = AccountConfig::empty("team");
    team.team_domain("https://team.cloudflareaccess.com")
        .unwrap()
        .application("app")
        .audience(["aud-1"])
        .unwrap()
        .principals_from_strs(["user", "service"])
        .unwrap();

    let mut accounts = BTreeMap::new();
    accounts.insert("team".into(), team);

    let registry = ConfigurationRegistry::from_config(bare_config(accounts)).unwrap();
    assert_eq!(
        registry.application("app").unwrap().principals,
        vec![PrincipalKind::User, PrincipalKind::Service]
    );
}

#[laravel::test]
async fn parses_application_enabled_false() {
    let mut team = AccountConfig::empty("team");
    team.team_domain("https://team.cloudflareaccess.com")
        .unwrap()
        .application("app")
        .audience(["aud-1"])
        .unwrap()
        .set_enabled(false);

    let mut accounts = BTreeMap::new();
    accounts.insert("team".into(), team);

    let registry = ConfigurationRegistry::from_config(bare_config(accounts)).unwrap();
    assert!(!registry.application("app").unwrap().enabled);
}
