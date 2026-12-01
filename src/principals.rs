use laravel::auth::Authenticatable;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::enums::PrincipalKind;
use crate::identity::AccessIdentity;

/// A verified Cloudflare Access principal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum Principal {
    User(UserPrincipal),
    Service(ServicePrincipal),
}

impl Principal {
    pub fn kind(&self) -> PrincipalKind {
        match self {
            Self::User(_) => PrincipalKind::User,
            Self::Service(_) => PrincipalKind::Service,
        }
    }

    pub fn account_name(&self) -> &str {
        match self {
            Self::User(user) => user.account_name(),
            Self::Service(service) => service.account_name(),
        }
    }

    pub fn application_name(&self) -> &str {
        match self {
            Self::User(user) => user.application_name(),
            Self::Service(service) => service.application_name(),
        }
    }

    pub fn issuer(&self) -> &str {
        match self {
            Self::User(user) => user.issuer(),
            Self::Service(service) => service.issuer(),
        }
    }

    pub fn audiences(&self) -> &[String] {
        match self {
            Self::User(user) => user.audiences(),
            Self::Service(service) => service.audiences(),
        }
    }

    pub fn claims(&self) -> &Value {
        match self {
            Self::User(user) => user.claims(),
            Self::Service(service) => service.claims(),
        }
    }

    pub fn as_user(&self) -> Option<&UserPrincipal> {
        match self {
            Self::User(user) => Some(user),
            Self::Service(_) => None,
        }
    }

    pub fn as_service(&self) -> Option<&ServicePrincipal> {
        match self {
            Self::Service(service) => Some(service),
            Self::User(_) => None,
        }
    }
}

impl Authenticatable for Principal {
    type Id = String;

    fn auth_id(&self) -> Self::Id {
        match self {
            Self::User(user) => user.subject().to_owned(),
            Self::Service(service) => service.common_name().to_owned(),
        }
    }

    fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// An SSO user principal verified from an Access JWT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UserPrincipal {
    account_name: String,
    application_name: String,
    issuer: String,
    audiences: Vec<String>,
    subject: String,
    email: String,
    country: Option<String>,
    identity_nonce: Option<String>,
    claims: Value,
    identity: Option<AccessIdentity>,
}

impl UserPrincipal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account_name: impl Into<String>,
        application_name: impl Into<String>,
        issuer: impl Into<String>,
        audiences: Vec<String>,
        subject: impl Into<String>,
        email: impl Into<String>,
        country: Option<String>,
        identity_nonce: Option<String>,
        claims: Value,
    ) -> Self {
        Self {
            account_name: account_name.into(),
            application_name: application_name.into(),
            issuer: issuer.into(),
            audiences,
            subject: subject.into(),
            email: email.into(),
            country,
            identity_nonce,
            claims,
            identity: None,
        }
    }

    pub fn kind(&self) -> PrincipalKind {
        PrincipalKind::User
    }

    pub fn account_name(&self) -> &str {
        &self.account_name
    }

    pub fn application_name(&self) -> &str {
        &self.application_name
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn country(&self) -> Option<&str> {
        self.country.as_deref()
    }

    pub fn identity_nonce(&self) -> Option<&str> {
        self.identity_nonce.as_deref()
    }

    pub fn claims(&self) -> &Value {
        &self.claims
    }

    pub fn identity(&self) -> Option<&AccessIdentity> {
        self.identity.as_ref()
    }

    pub fn with_identity(mut self, identity: AccessIdentity) -> Self {
        self.identity = Some(identity);
        self
    }
}

/// A service-token principal verified from an Access JWT.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServicePrincipal {
    account_name: String,
    application_name: String,
    issuer: String,
    audiences: Vec<String>,
    common_name: String,
    claims: Value,
}

impl ServicePrincipal {
    pub fn new(
        account_name: impl Into<String>,
        application_name: impl Into<String>,
        issuer: impl Into<String>,
        audiences: Vec<String>,
        common_name: impl Into<String>,
        claims: Value,
    ) -> Self {
        Self {
            account_name: account_name.into(),
            application_name: application_name.into(),
            issuer: issuer.into(),
            audiences,
            common_name: common_name.into(),
            claims,
        }
    }

    pub fn kind(&self) -> PrincipalKind {
        PrincipalKind::Service
    }

    pub fn account_name(&self) -> &str {
        &self.account_name
    }

    pub fn application_name(&self) -> &str {
        &self.application_name
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn audiences(&self) -> &[String] {
        &self.audiences
    }

    pub fn common_name(&self) -> &str {
        &self.common_name
    }

    pub fn claims(&self) -> &Value {
        &self.claims
    }
}
