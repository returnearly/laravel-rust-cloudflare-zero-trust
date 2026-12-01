use std::collections::BTreeMap;

use laravel::event::Event;
use serde_json::Value;

use crate::enums::PrincipalKind;

/// Dispatched when middleware verifies an Access JWT.
#[derive(Debug, Clone, Event)]
pub struct AccessAuthenticated {
    pub account: String,
    pub application: String,
    pub principal_kind: PrincipalKind,
    pub context: BTreeMap<String, Value>,
}

/// Dispatched when middleware rejects a request.
#[derive(Debug, Clone, Event)]
pub struct AccessAuthenticationFailed {
    pub reason_code: String,
    pub account: Option<String>,
    pub application: Option<String>,
    pub context: BTreeMap<String, Value>,
}

/// Dispatched when identity enrichment succeeds.
#[derive(Debug, Clone, Event)]
pub struct IdentityEnriched {
    pub account: String,
    pub application: String,
    pub subject: String,
}

/// Dispatched when JWKS keys are fetched and cached.
#[derive(Debug, Clone, Event)]
pub struct JwksRefreshed {
    pub account: String,
    pub issuer: String,
    pub kid: Option<String>,
    pub key_count: usize,
}

/// Dispatched when a JWKS refresh fails and no usable cached keys remain.
#[derive(Debug, Clone, Event)]
pub struct JwksRefreshFailed {
    pub account: String,
    pub issuer: String,
    pub kid: Option<String>,
    pub reason: String,
}
