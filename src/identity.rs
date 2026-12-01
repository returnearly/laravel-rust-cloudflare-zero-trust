use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Full Cloudflare Access identity payload from `/cdn-cgi/access/get-identity`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessIdentity {
    pub email: String,
    pub user_uuid: Option<String>,
    pub geo: Option<String>,
    pub ip: Option<String>,
    pub idp: Value,
    pub device_posture: Value,
    pub groups: Vec<String>,
    pub service_token_status: bool,
    pub service_token_id: Option<String>,
    pub raw: Value,
}

impl AccessIdentity {
    pub fn from_payload(payload: Value) -> Self {
        let object = payload.as_object();
        let idp = object
            .and_then(|map| map.get("idp"))
            .cloned()
            .unwrap_or(Value::Object(Default::default()));

        let mut groups = Vec::new();
        if let Some(Value::Array(items)) = idp.get("groups") {
            for item in items {
                if let Some(group) = item.as_str().filter(|value| !value.is_empty()) {
                    groups.push(group.to_owned());
                }
            }
        }

        Self {
            email: object
                .and_then(|map| map.get("email"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            user_uuid: object
                .and_then(|map| map.get("user_uuid"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            geo: object
                .and_then(|map| map.get("geo"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            ip: object
                .and_then(|map| map.get("ip"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            device_posture: object
                .and_then(|map| map.get("devicePosture"))
                .cloned()
                .unwrap_or(Value::Object(Default::default())),
            groups,
            service_token_status: object
                .and_then(|map| map.get("service_token_status"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            service_token_id: object
                .and_then(|map| map.get("service_token_id"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            idp,
            raw: payload,
        }
    }

    pub fn has_group(&self, group: &str) -> bool {
        self.groups.iter().any(|item| item == group)
    }
}
