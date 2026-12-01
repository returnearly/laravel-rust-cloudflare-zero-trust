use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::principals::Principal;

/// A cryptographically verified Cloudflare Access JWT and its principal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedAccessToken {
    pub token: String,
    pub header: Value,
    pub claims: Value,
    pub principal: Principal,
    pub expires_at: i64,
}

impl VerifiedAccessToken {
    pub fn kid(&self) -> Option<&str> {
        self.header.get("kid").and_then(Value::as_str)
    }

    pub fn identity_nonce(&self) -> Option<&str> {
        self.claims.get("identity_nonce").and_then(Value::as_str)
    }
}
