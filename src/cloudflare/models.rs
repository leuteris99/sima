use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
pub struct ApiErrorItem {
    pub code: Option<i64>,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct ResultInfo {
    pub page: Option<u32>,
    pub per_page: Option<u32>,
    pub total_pages: Option<u32>,
    pub total_count: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct ApiEnvelope<T> {
    pub success: bool,
    #[serde(default)]
    pub errors: Vec<ApiErrorItem>,
    pub result: Option<T>,
    pub result_info: Option<ResultInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenVerifyResult {
    pub id: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelConnection {
    pub id: Option<String>,
    pub colo_name: Option<String>,
    pub origin_ip: Option<String>,
    pub client_version: Option<String>,
    pub opened_at: Option<String>,
    #[serde(default)]
    pub is_pending_reconnect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub config_src: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub conns_active_at: Option<String>,
    #[serde(default)]
    pub conns_inactive_at: Option<String>,
    #[serde(default)]
    pub connections: Vec<TunnelConnection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTunnelResponse {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IngressRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "originRequest")]
    pub origin_request: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelConfigBody {
    #[serde(default)]
    pub ingress: Vec<IngressRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelConfigurationResult {
    #[serde(default)]
    pub tunnel_id: Option<String>,
    #[serde(default)]
    pub version: Option<u64>,
    #[serde(default)]
    pub config: TunnelConfigBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub proxied: bool,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CidrRoute {
    pub id: Option<String>,
    pub network: String,
    pub tunnel_id: String,
    #[serde(default)]
    pub tunnel_name: Option<String>,
    #[serde(default)]
    pub virtual_network_id: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualNetwork {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub is_default_network: bool,
    #[serde(default)]
    pub comment: Option<String>,
}

/// Modern Access App destination (replaces deprecated `self_hosted_domains`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessDestination {
    #[serde(rename = "type")]
    pub kind: String,
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicy {
    pub id: String,
    pub name: String,
    pub decision: String,
    #[serde(default)]
    pub include: Vec<serde_json::Value>,
    #[serde(default)]
    pub require: Vec<serde_json::Value>,
    #[serde(default)]
    pub exclude: Vec<serde_json::Value>,
    #[serde(default)]
    pub reusable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicyRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessApp {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub app_type: String,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub destinations: Vec<AccessDestination>,
    #[serde(default)]
    pub policies: Vec<serde_json::Value>,
    #[serde(default)]
    pub session_duration: Option<String>,
    #[serde(default)]
    pub app_launcher_visible: Option<bool>,
}

impl AccessApp {
    /// Returns all public hostnames covered by this Access app (preferring `destinations[]`).
    pub fn public_hostnames(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self
            .destinations
            .iter()
            .filter(|d| d.kind == "public")
            .map(|d| d.uri.to_ascii_lowercase())
            .collect();
        if hosts.is_empty()
            && let Some(dom) = &self.domain
        {
            hosts.push(dom.to_ascii_lowercase());
        }
        hosts
    }

    pub fn policy_ids(&self) -> Vec<String> {
        self.policies
            .iter()
            .filter_map(|p| {
                p.as_str()
                    .map(ToOwned::to_owned)
                    .or_else(|| p.get("id").and_then(|v| v.as_str()).map(ToOwned::to_owned))
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceToken {
    pub id: String,
    pub name: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub duration: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshCa {
    pub id: String,
    pub public_key: String,
}
