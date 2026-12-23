pub mod models;

pub use models::*;

use crate::error::{Result, SimaError};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::de::DeserializeOwned;
use std::time::Duration;

pub const DEFAULT_API_BASE: &str = "https://api.cloudflare.com/client/v4";
pub const CATCH_ALL_SERVICE: &str = "http_status:404";

#[derive(Debug, Clone)]
pub struct CloudflareClient {
    http: reqwest::Client,
    api_base: String,
    account_id: String,
}

impl CloudflareClient {
    pub fn new(api_token: &str, account_id: impl Into<String>) -> Result<Self> {
        Self::with_base(DEFAULT_API_BASE, api_token, account_id)
    }

    pub fn with_base(
        api_base: impl Into<String>,
        api_token: &str,
        account_id: impl Into<String>,
    ) -> Result<Self> {
        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {api_token}");
        let val = HeaderValue::from_str(&bearer)
            .map_err(|e| SimaError::Config(format!("invalid API token header: {e}")))?;
        headers.insert(AUTHORIZATION, val);

        let http = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(15))
            .build()?;

        Ok(Self {
            http,
            api_base: api_base.into().trim_end_matches('/').to_string(),
            account_id: account_id.into(),
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    // -------------------------------------------------------------------------
    // Token Verification
    // -------------------------------------------------------------------------

    pub async fn verify_token(&self) -> Result<TokenVerifyResult> {
        let url = format!("{}/user/tokens/verify", self.api_base);
        let env: ApiEnvelope<TokenVerifyResult> = self.get_json(&url).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty token verification result".into(),
        })
    }

    // -------------------------------------------------------------------------
    // Tunnels (`cfd_tunnel`)
    // -------------------------------------------------------------------------

    /// List active tunnels (`is_deleted=false` explicitly passed, fully paginated).
    pub async fn list_tunnels(&self) -> Result<Vec<TunnelSummary>> {
        let base = format!(
            "{}/accounts/{}/cfd_tunnel?is_deleted=false",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    pub async fn find_tunnel(&self, name_or_id: &str) -> Result<Option<TunnelSummary>> {
        let tunnels = self.list_tunnels().await?;
        Ok(tunnels
            .into_iter()
            .find(|t| t.id == name_or_id || t.name.eq_ignore_ascii_case(name_or_id)))
    }

    /// Create a remotely-managed tunnel (`config_src: "cloudflare"`).
    pub async fn create_tunnel(&self, name: &str) -> Result<CreateTunnelResponse> {
        let url = format!("{}/accounts/{}/cfd_tunnel", self.api_base, self.account_id);
        let body = serde_json::json!({
            "name": name,
            "config_src": "cloudflare",
        });
        let env: ApiEnvelope<CreateTunnelResponse> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty result creating tunnel".into(),
        })
    }

    /// Clean up active connections before deleting a tunnel (`--force`).
    pub async fn cleanup_tunnel_connections(&self, tunnel_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/connections",
            self.api_base, self.account_id, tunnel_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    pub async fn delete_tunnel(&self, tunnel_id: &str, force: bool) -> Result<()> {
        if force {
            let _ = self.cleanup_tunnel_connections(tunnel_id).await;
        }
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}",
            self.api_base, self.account_id, tunnel_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    /// Fetch a tunnel's run token (`GET /cfd_tunnel/{id}/token`).
    pub async fn get_tunnel_token(&self, tunnel_id: &str) -> Result<String> {
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/token",
            self.api_base, self.account_id, tunnel_id
        );
        let env: ApiEnvelope<String> = self.get_json(&url).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty tunnel token result".into(),
        })
    }

    pub async fn get_tunnel_configuration(
        &self,
        tunnel_id: &str,
    ) -> Result<TunnelConfigurationResult> {
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/configurations",
            self.api_base, self.account_id, tunnel_id
        );
        let env: ApiEnvelope<TunnelConfigurationResult> = self.get_json(&url).await?;
        Ok(env.result.unwrap_or_default())
    }

    /// Replace remotely-managed ingress rules (always terminates with `http_status:404`).
    pub async fn put_tunnel_configuration(
        &self,
        tunnel_id: &str,
        rules: Vec<IngressRule>,
    ) -> Result<TunnelConfigurationResult> {
        let url = format!(
            "{}/accounts/{}/cfd_tunnel/{}/configurations",
            self.api_base, self.account_id, tunnel_id
        );
        let normalized = normalize_ingress(rules);
        let body = serde_json::json!({
            "config": {
                "ingress": normalized,
            }
        });
        let env: ApiEnvelope<TunnelConfigurationResult> = self.put_json(&url, &body).await?;
        Ok(env.result.unwrap_or_default())
    }

    // -------------------------------------------------------------------------
    // DNS Records (`/zones/{zone_id}/dns_records`)
    // -------------------------------------------------------------------------

    pub async fn list_dns_records(
        &self,
        zone_id: &str,
        name: Option<&str>,
    ) -> Result<Vec<DnsRecord>> {
        let base = match name {
            Some(n) => format!(
                "{}/zones/{}/dns_records?name={}",
                self.api_base,
                zone_id,
                urlencoding_minimal(n)
            ),
            None => format!("{}/zones/{}/dns_records?", self.api_base, zone_id),
        };
        self.get_paginated(&base).await
    }

    /// Upsert a proxied CNAME `<hostname> -> <tunnel_id>.cfargotunnel.com`.
    pub async fn upsert_tunnel_cname(
        &self,
        zone_id: &str,
        hostname: &str,
        tunnel_id: &str,
        comment: Option<&str>,
    ) -> Result<DnsRecord> {
        let target = format!("{tunnel_id}.cfargotunnel.com");
        let existing = self.list_dns_records(zone_id, Some(hostname)).await?;
        let cname = existing
            .into_iter()
            .find(|r| r.name.eq_ignore_ascii_case(hostname) && r.record_type == "CNAME");

        let body = serde_json::json!({
            "type": "CNAME",
            "name": hostname,
            "content": target,
            "proxied": true,
            "ttl": 1,
            "comment": comment.unwrap_or("Managed by sima"),
        });

        let env: ApiEnvelope<DnsRecord> = if let Some(rec) = cname {
            let url = format!("{}/zones/{}/dns_records/{}", self.api_base, zone_id, rec.id);
            self.put_json(&url, &body).await?
        } else {
            let url = format!("{}/zones/{}/dns_records", self.api_base, zone_id);
            self.post_json(&url, &body).await?
        };
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty DNS upsert result".into(),
        })
    }

    pub async fn delete_dns_cname(&self, zone_id: &str, hostname: &str) -> Result<bool> {
        let existing = self.list_dns_records(zone_id, Some(hostname)).await?;
        let Some(rec) = existing
            .into_iter()
            .find(|r| r.name.eq_ignore_ascii_case(hostname) && r.record_type == "CNAME")
        else {
            return Ok(false);
        };
        let url = format!("{}/zones/{}/dns_records/{}", self.api_base, zone_id, rec.id);
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(true)
    }

    // -------------------------------------------------------------------------
    // Private Networks (`teamnet/routes`, `teamnet/virtual_networks`)
    // -------------------------------------------------------------------------

    pub async fn list_cidr_routes(&self) -> Result<Vec<CidrRoute>> {
        let base = format!(
            "{}/accounts/{}/teamnet/routes?is_deleted=false",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    pub async fn create_cidr_route(
        &self,
        network: &str,
        tunnel_id: &str,
        virtual_network_id: Option<&str>,
        comment: Option<&str>,
    ) -> Result<CidrRoute> {
        let url = format!(
            "{}/accounts/{}/teamnet/routes",
            self.api_base, self.account_id
        );
        let mut body = serde_json::json!({
            "network": network,
            "tunnel_id": tunnel_id,
        });
        if let Some(vnet) = virtual_network_id {
            body["virtual_network_id"] = serde_json::json!(vnet);
        }
        if let Some(c) = comment {
            body["comment"] = serde_json::json!(c);
        }
        let env: ApiEnvelope<CidrRoute> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty CIDR route result".into(),
        })
    }

    pub async fn delete_cidr_route(&self, route_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/teamnet/routes/{}",
            self.api_base, self.account_id, route_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    pub async fn list_virtual_networks(&self) -> Result<Vec<VirtualNetwork>> {
        let base = format!(
            "{}/accounts/{}/teamnet/virtual_networks?is_deleted=false",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    pub async fn create_virtual_network(
        &self,
        name: &str,
        comment: Option<&str>,
    ) -> Result<VirtualNetwork> {
        let url = format!(
            "{}/accounts/{}/teamnet/virtual_networks",
            self.api_base, self.account_id
        );
        let body = serde_json::json!({
            "name": name,
            "comment": comment.unwrap_or("Managed by sima"),
        });
        let env: ApiEnvelope<VirtualNetwork> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty virtual network result".into(),
        })
    }

    pub async fn delete_virtual_network(&self, vnet_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/teamnet/virtual_networks/{}",
            self.api_base, self.account_id, vnet_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Cloudflare Access: Reusable Policies, Apps (`destinations[]`), Tokens, CA
    // -------------------------------------------------------------------------

    pub async fn list_access_policies(&self) -> Result<Vec<AccessPolicy>> {
        let base = format!(
            "{}/accounts/{}/access/policies?",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    pub async fn create_access_policy(
        &self,
        name: &str,
        decision: &str,
        include: Vec<serde_json::Value>,
        require: Vec<serde_json::Value>,
        exclude: Vec<serde_json::Value>,
    ) -> Result<AccessPolicy> {
        let url = format!(
            "{}/accounts/{}/access/policies",
            self.api_base, self.account_id
        );
        let body = serde_json::json!({
            "name": name,
            "decision": decision,
            "include": include,
            "require": require,
            "exclude": exclude,
        });
        let env: ApiEnvelope<AccessPolicy> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty access policy result".into(),
        })
    }

    pub async fn update_access_policy(
        &self,
        policy_id: &str,
        name: &str,
        decision: &str,
        include: Vec<serde_json::Value>,
        require: Vec<serde_json::Value>,
        exclude: Vec<serde_json::Value>,
    ) -> Result<AccessPolicy> {
        let url = format!(
            "{}/accounts/{}/access/policies/{}",
            self.api_base, self.account_id, policy_id
        );
        let body = serde_json::json!({
            "name": name,
            "decision": decision,
            "include": include,
            "require": require,
            "exclude": exclude,
        });
        let env: ApiEnvelope<AccessPolicy> = self.put_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty access policy update result".into(),
        })
    }

    pub async fn delete_access_policy(&self, policy_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/access/policies/{}",
            self.api_base, self.account_id, policy_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    pub async fn list_access_apps(&self) -> Result<Vec<AccessApp>> {
        let base = format!(
            "{}/accounts/{}/access/apps?",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    /// Create a self-hosted Access application using modern `destinations[]` and reusable policy IDs.
    pub async fn create_access_app(
        &self,
        name: &str,
        hostname: &str,
        policy_ids: &[String],
        browser_terminal: Option<&str>,
    ) -> Result<AccessApp> {
        let url = format!("{}/accounts/{}/access/apps", self.api_base, self.account_id);
        let app_type = browser_terminal.unwrap_or("self_hosted");
        let policies: Vec<AccessPolicyRef> = policy_ids
            .iter()
            .enumerate()
            .map(|(i, id)| AccessPolicyRef {
                id: id.clone(),
                precedence: Some((i + 1) as u32),
            })
            .collect();
        let body = serde_json::json!({
            "name": name,
            "type": app_type,
            "domain": hostname,
            "destinations": [
                AccessDestination {
                    kind: "public".into(),
                    uri: hostname.into(),
                }
            ],
            "policies": policies,
            "session_duration": "24h",
        });
        let env: ApiEnvelope<AccessApp> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty access app result".into(),
        })
    }

    pub async fn delete_access_app(&self, app_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/access/apps/{}",
            self.api_base, self.account_id, app_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    pub async fn list_service_tokens(&self) -> Result<Vec<ServiceToken>> {
        let base = format!(
            "{}/accounts/{}/access/service_tokens?",
            self.api_base, self.account_id
        );
        self.get_paginated(&base).await
    }

    pub async fn create_service_token(&self, name: &str, duration: &str) -> Result<ServiceToken> {
        let url = format!(
            "{}/accounts/{}/access/service_tokens",
            self.api_base, self.account_id
        );
        let body = serde_json::json!({
            "name": name,
            "duration": duration,
        });
        let env: ApiEnvelope<ServiceToken> = self.post_json(&url, &body).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty service token result".into(),
        })
    }

    pub async fn refresh_service_token(&self, token_id: &str) -> Result<ServiceToken> {
        let url = format!(
            "{}/accounts/{}/access/service_tokens/{}/refresh",
            self.api_base, self.account_id, token_id
        );
        let env: ApiEnvelope<ServiceToken> = self.post_json(&url, &serde_json::json!({})).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty service token refresh result".into(),
        })
    }

    pub async fn delete_service_token(&self, token_id: &str) -> Result<()> {
        let url = format!(
            "{}/accounts/{}/access/service_tokens/{}",
            self.api_base, self.account_id, token_id
        );
        let _: ApiEnvelope<serde_json::Value> = self.delete_json(&url).await?;
        Ok(())
    }

    pub async fn list_ssh_cas(&self) -> Result<Vec<SshCa>> {
        let url = format!(
            "{}/accounts/{}/access/gateway_ca",
            self.api_base, self.account_id
        );
        let env: ApiEnvelope<Vec<SshCa>> = self.get_json(&url).await?;
        Ok(env.result.unwrap_or_default())
    }

    pub async fn generate_ssh_ca(&self) -> Result<SshCa> {
        let url = format!(
            "{}/accounts/{}/access/gateway_ca",
            self.api_base, self.account_id
        );
        let env: ApiEnvelope<SshCa> = self.post_json(&url, &serde_json::json!({})).await?;
        env.result.ok_or_else(|| SimaError::CloudflareApi {
            status: 200,
            message: "empty SSH CA result".into(),
        })
    }

    // -------------------------------------------------------------------------
    // HTTP Helpers
    // -------------------------------------------------------------------------

    async fn get_paginated<T: DeserializeOwned>(&self, base_with_query: &str) -> Result<Vec<T>> {
        let mut all = Vec::new();
        let mut page = 1u32;
        let sep = if base_with_query.ends_with('?') {
            ""
        } else {
            "&"
        };
        loop {
            let url = format!("{base_with_query}{sep}per_page=100&page={page}");
            let env: ApiEnvelope<Vec<T>> = self.get_json(&url).await?;
            let batch = env.result.unwrap_or_default();
            let done = match env.result_info.and_then(|ri| ri.total_pages) {
                Some(total) => page >= total || total == 0,
                None => batch.len() < 100,
            };
            all.extend(batch);
            if done {
                break;
            }
            page += 1;
        }
        Ok(all)
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<ApiEnvelope<T>> {
        let resp = self.http.get(url).send().await?;
        parse_envelope(resp).await
    }

    async fn post_json<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<ApiEnvelope<T>> {
        let resp = self.http.post(url).json(body).send().await?;
        parse_envelope(resp).await
    }

    async fn put_json<T: DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<ApiEnvelope<T>> {
        let resp = self.http.put(url).json(body).send().await?;
        parse_envelope(resp).await
    }

    async fn delete_json<T: DeserializeOwned>(&self, url: &str) -> Result<ApiEnvelope<T>> {
        let resp = self.http.delete(url).send().await?;
        parse_envelope(resp).await
    }
}

async fn parse_envelope<T: DeserializeOwned>(resp: reqwest::Response) -> Result<ApiEnvelope<T>> {
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    let env: ApiEnvelope<T> =
        serde_json::from_str(&text).map_err(|_| SimaError::CloudflareApi {
            status,
            message: if text.is_empty() {
                "empty response body".into()
            } else {
                text.chars().take(240).collect()
            },
        })?;
    if !env.success {
        let message = env
            .errors
            .first()
            .map(|e| e.message.clone())
            .unwrap_or_else(|| "unknown Cloudflare API error".into());
        return Err(SimaError::CloudflareApi { status, message });
    }
    Ok(env)
}

fn urlencoding_minimal(input: &str) -> String {
    input
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// Ensure a tunnel ingress list always terminates with the mandatory `http_status:404` catch-all.
pub fn normalize_ingress(mut rules: Vec<IngressRule>) -> Vec<IngressRule> {
    rules.retain(|r| r.hostname.is_some() || r.path.is_some());
    rules.push(IngressRule {
        hostname: None,
        path: None,
        service: CATCH_ALL_SERVICE.to_string(),
        origin_request: None,
    });
    rules
}

/// Returns true if `hostname` is more than one subdomain level beneath `base_domain`,
/// which requires a Cloudflare Advanced Certificate instead of Universal SSL.
pub fn is_multi_level_subdomain(hostname: &str, base_domain: &str) -> bool {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = base_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{base}");
    match host.strip_suffix(&suffix) {
        Some(prefix) => prefix.contains('.'),
        None => false,
    }
}

/// Derive tunnel health status from connections when Cloudflare omits explicit `status`.
pub fn derive_tunnel_status(summary: &TunnelSummary) -> &'static str {
    if let Some(status) = summary.status.as_deref() {
        return match status {
            "healthy" => "healthy",
            "degraded" => "degraded",
            "down" => "down",
            "inactive" => "inactive",
            _ => "unknown",
        };
    }
    if summary.connections.is_empty() {
        "down"
    } else if summary.connections.iter().any(|c| c.is_pending_reconnect) {
        "degraded"
    } else {
        "healthy"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_cf(handler: fn(&str, &str) -> (u16, String)) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                let (status, body) = handler(method, path);
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn normalize_ingress_appends_single_catch_all() {
        let rules = normalize_ingress(vec![
            IngressRule {
                hostname: Some("ssh.example.com".into()),
                path: None,
                service: "ssh://localhost:22".into(),
                origin_request: None,
            },
            IngressRule {
                hostname: None,
                path: None,
                service: "http_status:503".into(),
                origin_request: None,
            },
        ]);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].service, CATCH_ALL_SERVICE);
        assert!(rules[1].hostname.is_none());
    }

    #[test]
    fn detects_multi_level_subdomains() {
        assert!(!is_multi_level_subdomain(
            "prod-ssh.example.com",
            "example.com"
        ));
        assert!(is_multi_level_subdomain(
            "ssh.prod.example.com",
            "example.com"
        ));
    }

    #[tokio::test]
    async fn client_paginates_tunnels_with_is_deleted_false() {
        let base = spawn_mock_cf(|_method, path| {
            assert!(path.contains("is_deleted=false"));
            if path.contains("&page=1") {
                (
                    200,
                    r#"{"success":true,"errors":[],"result":[{"id":"t1","name":"eu-1","status":"healthy","config_src":"cloudflare","connections":[]}],"result_info":{"page":1,"per_page":100,"total_pages":2}}"#.into(),
                )
            } else {
                (
                    200,
                    r#"{"success":true,"errors":[],"result":[{"id":"t2","name":"us-1","status":"down","config_src":"cloudflare","connections":[]}],"result_info":{"page":2,"per_page":100,"total_pages":2}}"#.into(),
                )
            }
        })
        .await;

        let cf = CloudflareClient::with_base(base, "tok", "acct-1").unwrap();
        let tunnels = cf.list_tunnels().await.unwrap();
        assert_eq!(tunnels.len(), 2);
        assert_eq!(tunnels[0].name, "eu-1");
        assert_eq!(tunnels[1].name, "us-1");
    }
}
