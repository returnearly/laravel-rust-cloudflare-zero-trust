use std::collections::BTreeMap;
use std::sync::Arc;

use jsonwebtoken::{Algorithm, Validation, decode};
use serde_json::Value;

use crate::configuration::{AccountConfig, ApplicationConfig, ConfigurationRegistry};
use crate::enums::PrincipalKind;
use crate::error::{CloudflareZeroTrustError, context_map, ctx_str};
use crate::jwks::JwksProvider;
use crate::jwt::VerifiedAccessToken;
use crate::principals::{Principal, ServicePrincipal, UserPrincipal};
use crate::time_util::unix_timestamp;

#[derive(Clone)]
pub struct VerifyCloudflareAccessToken {
    jwks: Arc<dyn JwksProvider>,
    registry: Arc<ConfigurationRegistry>,
}

impl VerifyCloudflareAccessToken {
    pub fn new(jwks: Arc<dyn JwksProvider>, registry: Arc<ConfigurationRegistry>) -> Self {
        Self { jwks, registry }
    }

    pub async fn handle(
        &self,
        token: impl AsRef<str>,
        account: &AccountConfig,
        application: &ApplicationConfig,
    ) -> Result<VerifiedAccessToken, CloudflareZeroTrustError> {
        let token = token.as_ref();
        let header = self.decode_header(token)?;
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                CloudflareZeroTrustError::invalid_access_token(
                    "missing_kid",
                    "Access token header is missing a kid.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                    ]),
                )
            })?;

        let alg = header.get("alg").and_then(Value::as_str);
        if alg != Some("RS256") {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "invalid_algorithm",
                "Access token must use RS256.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    ("alg", ctx_str(alg.unwrap_or_default())),
                ]),
            ));
        }

        let mut keys = self.jwks.get_keys(account).await?;
        if !keys.contains_key(kid) {
            keys = self.jwks.refresh_keys(account, Some(kid)).await?;
        }

        let decoding_key = keys.get(kid).ok_or_else(|| {
            CloudflareZeroTrustError::invalid_access_token(
                "unknown_kid",
                "Access token kid is not present in the Cloudflare JWKS.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    ("kid", ctx_str(kid)),
                ]),
            )
        })?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = self.registry.config.clock_leeway;
        validation.validate_aud = false;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iat"]);

        let claims = decode::<Value>(token, decoding_key, &validation)
            .map(|data| data.claims)
            .map_err(|_| {
                CloudflareZeroTrustError::invalid_access_token(
                    "invalid_signature_or_claims",
                    "Access token failed cryptographic or temporal validation.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                        ("kid", ctx_str(kid)),
                    ]),
                )
            })?;

        self.assert_common_claims(&claims, account, application)?;
        let principal = self.principal_from_claims(&claims, account, application)?;

        let expires_at = claims
            .get("exp")
            .and_then(Value::as_i64)
            .or_else(|| {
                claims
                    .get("exp")
                    .and_then(Value::as_u64)
                    .map(|value| value as i64)
            })
            .unwrap_or_else(unix_timestamp);

        Ok(VerifiedAccessToken {
            token: token.to_owned(),
            header,
            claims,
            principal,
            expires_at,
        })
    }

    fn decode_header(&self, token: &str) -> Result<Value, CloudflareZeroTrustError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "malformed_token",
                "Access token must be a compact JWS.",
                BTreeMap::new(),
            ));
        }

        // Decode the unprotected header JSON ourselves so algorithm-confusion tokens
        // (for example `alg=none`) are rejected by our explicit RS256 check rather than
        // by the JWT library refusing to parse the header at all.
        let header_bytes =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[0])
                .or_else(|_| {
                    base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE, parts[0])
                })
                .map_err(|_| {
                    CloudflareZeroTrustError::invalid_access_token(
                        "malformed_header",
                        "Access token header could not be decoded.",
                        BTreeMap::new(),
                    )
                })?;

        let header: Value = serde_json::from_slice(&header_bytes).map_err(|_| {
            CloudflareZeroTrustError::invalid_access_token(
                "malformed_header",
                "Access token header must be a JSON object.",
                BTreeMap::new(),
            )
        })?;

        if !header.is_object() {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "malformed_header",
                "Access token header must be a JSON object.",
                BTreeMap::new(),
            ));
        }

        Ok(header)
    }

    fn assert_common_claims(
        &self,
        claims: &Value,
        account: &AccountConfig,
        application: &ApplicationConfig,
    ) -> Result<(), CloudflareZeroTrustError> {
        let issuer = claims.get("iss").and_then(Value::as_str);
        let expected = account.issuer_value().trim_end_matches('/');
        let actual = issuer.map(|value| value.trim_end_matches('/'));

        if actual != Some(expected) {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "invalid_issuer",
                "Access token issuer does not match the configured account.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    ("issuer", ctx_str(issuer.unwrap_or_default())),
                ]),
            ));
        }

        let audiences = normalize_audience(claims.get("aud"));
        let matched: Vec<String> = audiences
            .iter()
            .filter(|audience| {
                application
                    .audiences
                    .iter()
                    .any(|allowed| allowed == *audience)
            })
            .cloned()
            .collect();

        if matched.is_empty() {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "invalid_audience",
                "Access token audience is not allowed for this application.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
            ));
        }

        if claims.get("type").and_then(Value::as_str) != Some("app") {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "invalid_type",
                "Access token type must be app.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    (
                        "type",
                        ctx_str(
                            claims
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or_default(),
                        ),
                    ),
                ]),
            ));
        }

        if !claims.get("exp").map(is_numeric).unwrap_or(false) {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "missing_exp",
                "Access token is missing an expiration claim.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
            ));
        }

        if !claims.get("iat").map(is_numeric).unwrap_or(false) {
            return Err(CloudflareZeroTrustError::invalid_access_token(
                "missing_iat",
                "Access token is missing an issued-at claim.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
            ));
        }

        Ok(())
    }

    fn principal_from_claims(
        &self,
        claims: &Value,
        account: &AccountConfig,
        application: &ApplicationConfig,
    ) -> Result<Principal, CloudflareZeroTrustError> {
        let audiences: Vec<String> = normalize_audience(claims.get("aud"))
            .into_iter()
            .filter(|audience| {
                application
                    .audiences
                    .iter()
                    .any(|allowed| allowed == audience)
            })
            .collect();

        let sub = claims.get("sub").and_then(Value::as_str);
        let common_name = claims.get("common_name").and_then(Value::as_str);
        let email = claims.get("email").and_then(Value::as_str);

        let is_service = common_name.is_some_and(|value| !value.is_empty())
            && sub.map(|value| value.is_empty()).unwrap_or(true);

        if is_service {
            if !application.allows_principal(PrincipalKind::Service) {
                return Err(CloudflareZeroTrustError::disallowed_principal(
                    "Service principals are not allowed for this application.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                        ("principal", ctx_str(PrincipalKind::Service.as_str())),
                    ]),
                ));
            }

            return Ok(Principal::Service(ServicePrincipal::new(
                account.name.clone(),
                application.name.clone(),
                account.issuer_value(),
                audiences,
                common_name.unwrap(),
                claims.clone(),
            )));
        }

        if !application.allows_principal(PrincipalKind::User) {
            return Err(CloudflareZeroTrustError::disallowed_principal(
                "User principals are not allowed for this application.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                    ("principal", ctx_str(PrincipalKind::User.as_str())),
                ]),
            ));
        }

        let sub = sub.filter(|value| !value.is_empty()).ok_or_else(|| {
            CloudflareZeroTrustError::invalid_access_token(
                "missing_sub",
                "User access token is missing a subject claim.",
                context_map([
                    ("account", ctx_str(account.name.clone())),
                    ("application", ctx_str(application.name.clone())),
                ]),
            )
        })?;

        let email = email
            .filter(|value| !value.is_empty() && value.contains('@'))
            .ok_or_else(|| {
                CloudflareZeroTrustError::invalid_access_token(
                    "invalid_email",
                    "User access token must include a valid email claim.",
                    context_map([
                        ("account", ctx_str(account.name.clone())),
                        ("application", ctx_str(application.name.clone())),
                    ]),
                )
            })?;

        Ok(Principal::User(UserPrincipal::new(
            account.name.clone(),
            application.name.clone(),
            account.issuer_value(),
            audiences,
            sub,
            email,
            claims
                .get("country")
                .and_then(Value::as_str)
                .map(str::to_owned),
            claims
                .get("identity_nonce")
                .and_then(Value::as_str)
                .map(str::to_owned),
            claims.clone(),
        )))
    }
}

fn normalize_audience(audience: Option<&Value>) -> Vec<String> {
    match audience {
        Some(Value::String(value)) if !value.is_empty() => vec![value.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

fn is_numeric(value: &Value) -> bool {
    value.as_i64().is_some() || value.as_u64().is_some() || value.as_f64().is_some()
}
