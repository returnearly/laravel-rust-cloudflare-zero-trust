use std::collections::BTreeMap;

use serde_json::Value;
use thiserror::Error;

/// Typed Cloudflare Zero Trust failures with reason codes and safe context.
#[derive(Debug, Error)]
pub enum CloudflareZeroTrustError {
    #[error("{message}")]
    MissingAccessToken {
        message: String,
        reason_code: &'static str,
        context: BTreeMap<String, Value>,
        status: u16,
    },
    #[error("{message}")]
    InvalidAccessToken {
        message: String,
        reason_code: String,
        context: BTreeMap<String, Value>,
        status: u16,
    },
    #[error("{message}")]
    DisallowedPrincipal {
        message: String,
        reason_code: &'static str,
        context: BTreeMap<String, Value>,
        status: u16,
    },
    #[error("{message}")]
    InvalidConfiguration {
        message: String,
        reason_code: &'static str,
        context: BTreeMap<String, Value>,
        status: u16,
    },
    #[error("{message}")]
    JwksUnavailable {
        message: String,
        reason_code: &'static str,
        context: BTreeMap<String, Value>,
        status: u16,
        cause: Option<String>,
    },
    #[error("{message}")]
    IdentityUnavailable {
        message: String,
        reason_code: &'static str,
        context: BTreeMap<String, Value>,
        status: u16,
        cause: Option<String>,
    },
}

impl CloudflareZeroTrustError {
    pub fn reason_code(&self) -> &str {
        match self {
            Self::MissingAccessToken { reason_code, .. } => reason_code,
            Self::InvalidAccessToken { reason_code, .. } => reason_code,
            Self::DisallowedPrincipal { reason_code, .. } => reason_code,
            Self::InvalidConfiguration { reason_code, .. } => reason_code,
            Self::JwksUnavailable { reason_code, .. } => reason_code,
            Self::IdentityUnavailable { reason_code, .. } => reason_code,
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Self::MissingAccessToken { status, .. }
            | Self::InvalidAccessToken { status, .. }
            | Self::DisallowedPrincipal { status, .. }
            | Self::InvalidConfiguration { status, .. }
            | Self::JwksUnavailable { status, .. }
            | Self::IdentityUnavailable { status, .. } => *status,
        }
    }

    pub fn context(&self) -> &BTreeMap<String, Value> {
        match self {
            Self::MissingAccessToken { context, .. }
            | Self::InvalidAccessToken { context, .. }
            | Self::DisallowedPrincipal { context, .. }
            | Self::InvalidConfiguration { context, .. }
            | Self::JwksUnavailable { context, .. }
            | Self::IdentityUnavailable { context, .. } => context,
        }
    }

    pub fn account(&self) -> Option<&str> {
        self.context().get("account").and_then(Value::as_str)
    }

    pub fn application(&self) -> Option<&str> {
        self.context().get("application").and_then(Value::as_str)
    }

    pub fn missing_token(context: BTreeMap<String, Value>) -> Self {
        Self::MissingAccessToken {
            message: "Missing Cloudflare Access JWT assertion header.".into(),
            reason_code: "missing_token",
            context,
            status: 401,
        }
    }

    pub fn invalid_access_token(
        reason_code: impl Into<String>,
        message: impl Into<String>,
        context: BTreeMap<String, Value>,
    ) -> Self {
        Self::InvalidAccessToken {
            message: message.into(),
            reason_code: reason_code.into(),
            context,
            status: 401,
        }
    }

    pub fn disallowed_principal(
        message: impl Into<String>,
        context: BTreeMap<String, Value>,
    ) -> Self {
        Self::DisallowedPrincipal {
            message: message.into(),
            reason_code: "disallowed_principal",
            context,
            status: 403,
        }
    }

    pub fn invalid_configuration(
        message: impl Into<String>,
        context: BTreeMap<String, Value>,
    ) -> Self {
        Self::InvalidConfiguration {
            message: message.into(),
            reason_code: "invalid_configuration",
            context,
            status: 500,
        }
    }

    pub fn jwks_unavailable(
        message: impl Into<String>,
        context: BTreeMap<String, Value>,
        cause: Option<String>,
    ) -> Self {
        Self::JwksUnavailable {
            message: message.into(),
            reason_code: "jwks_unavailable",
            context,
            status: 503,
            cause,
        }
    }

    pub fn identity_unavailable(
        message: impl Into<String>,
        context: BTreeMap<String, Value>,
        cause: Option<String>,
    ) -> Self {
        Self::IdentityUnavailable {
            message: message.into(),
            reason_code: "identity_unavailable",
            context,
            status: 503,
            cause,
        }
    }

    pub fn source_message(error: impl std::fmt::Display) -> Option<String> {
        Some(error.to_string())
    }

    pub fn client_message(&self) -> &'static str {
        match self.status() {
            403 => "Forbidden.",
            500 => "Cloudflare Access is misconfigured.",
            503 => "Service Unavailable.",
            _ => "Unauthenticated.",
        }
    }
}

/// Convert a stringly map into JSON context values.
pub fn context_map<I, K>(entries: I) -> BTreeMap<String, Value>
where
    I: IntoIterator<Item = (K, Value)>,
    K: Into<String>,
{
    entries
        .into_iter()
        .map(|(key, value)| (key.into(), value))
        .collect()
}

pub fn ctx_str(value: impl Into<String>) -> Value {
    Value::String(value.into())
}
