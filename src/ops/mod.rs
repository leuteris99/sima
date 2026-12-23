use crate::cloudflare::{
    AccessApp, AccessPolicy, CidrRoute, CloudflareClient, IngressRule, ServiceToken, TunnelSummary,
    VirtualNetwork, derive_tunnel_status, is_multi_level_subdomain,
};
use crate::error::{Result, SimaError};
use crate::manifest::{
    AccessSpec, CidrRouteSpec, DiffOp, Manifest, PolicySpec, Protocol, ResourceSpec, TunnelSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredResource {
    pub name: String,
    pub hostname: String,
    pub service: String,
    pub protocol: Protocol,
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub tunnel_status: String,
    pub access_app_id: Option<String>,
    pub access_policies: Vec<String>,
    pub browser_terminal: bool,
}

impl DiscoveredResource {
    pub fn is_protected(&self) -> bool {
        self.access_app_id.is_some()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveState {
    pub tunnels: Vec<TunnelSummary>,
    pub tunnel_ingress: HashMap<String, Vec<IngressRule>>,
    pub resources: Vec<DiscoveredResource>,
    pub cidr_routes: Vec<CidrRoute>,
    pub virtual_networks: Vec<VirtualNetwork>,
    pub access_apps: Vec<AccessApp>,
    pub access_policies: Vec<AccessPolicy>,
    pub service_tokens: Vec<ServiceToken>,
    pub warnings: Vec<String>,
}

/// Infer resource protocol from a Cloudflare Tunnel ingress `service` URL.
pub fn infer_protocol(service: &str) -> Protocol {
    let s = service.trim().to_ascii_lowercase();
    if s.starts_with("ssh://") {
        Protocol::Ssh
    } else if s.starts_with("tcp://") {
        Protocol::Tcp
    } else if s.starts_with("https://") {
        Protocol::Https
    } else if s.starts_with("http://") {
        Protocol::Http
    } else if s.starts_with("rdp://") {
        Protocol::Rdp
    } else if s.starts_with("smb://") {
        Protocol::Smb
    } else if s.starts_with("unix:") {
        Protocol::Unix
    } else if s == "bastion" {
        Protocol::Bastion
    } else {
        Protocol::Http
    }
}

/// Derive a clean resource alias from a public hostname relative to `base_domain`.
pub fn alias_from_hostname(hostname: &str, base_domain: &str) -> String {
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    let base = base_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !base.is_empty()
        && let Some(stripped) = host.strip_suffix(&format!(".{base}"))
    {
        return stripped.to_string();
    }
    host
}

/// Fetch live Cloudflare state concurrently (bounded to 8 concurrent tunnel config fetches,
/// degrading non-fatally on optional permission failures).
pub async fn discover_live_state(cf: &CloudflareClient, base_domain: &str) -> Result<LiveState> {
    let mut state = LiveState::default();

    let (tunnels_res, routes_res, vnets_res, apps_res, policies_res, tokens_res) = tokio::join!(
        cf.list_tunnels(),
        cf.list_cidr_routes(),
        cf.list_virtual_networks(),
        cf.list_access_apps(),
        cf.list_access_policies(),
        cf.list_service_tokens(),
    );

    state.tunnels = tunnels_res?;

    match routes_res {
        Ok(v) => state.cidr_routes = v,
        Err(e) => state.warnings.push(format!("cidr routes unavailable: {e}")),
    }
    match vnets_res {
        Ok(v) => state.virtual_networks = v,
        Err(e) => state
            .warnings
            .push(format!("virtual networks unavailable: {e}")),
    }
    match apps_res {
        Ok(v) => state.access_apps = v,
        Err(e) => state.warnings.push(format!("access apps unavailable: {e}")),
    }
    match policies_res {
        Ok(v) => state.access_policies = v,
        Err(e) => state
            .warnings
            .push(format!("access policies unavailable: {e}")),
    }
    match tokens_res {
        Ok(v) => state.service_tokens = v,
        Err(e) => state
            .warnings
            .push(format!("service tokens unavailable: {e}")),
    }

    // Fetch per-tunnel ingress configs with concurrency capped at 8.
    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::new();
    for t in &state.tunnels {
        if t.config_src.as_deref() == Some("local") {
            continue;
        }
        let client = cf.clone();
        let tid = t.id.clone();
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await;
            let res = client.get_tunnel_configuration(&tid).await;
            (tid, res)
        }));
    }

    for h in handles {
        if let Ok((tid, res)) = h.await {
            match res {
                Ok(cfg) => {
                    state.tunnel_ingress.insert(tid, cfg.config.ingress);
                }
                Err(e) => state
                    .warnings
                    .push(format!("ingress fetch failed for tunnel {tid}: {e}")),
            }
        }
    }

    // Build lookup maps for Access apps & policy names.
    let policy_names: HashMap<&str, &str> = state
        .access_policies
        .iter()
        .map(|p| (p.id.as_str(), p.name.as_str()))
        .collect();
    let mut app_by_host: HashMap<String, &AccessApp> = HashMap::new();
    for app in &state.access_apps {
        for h in app.public_hostnames() {
            app_by_host.insert(h, app);
        }
    }

    for t in &state.tunnels {
        let status = derive_tunnel_status(t).to_string();
        if let Some(rules) = state.tunnel_ingress.get(&t.id) {
            for rule in rules {
                let Some(hostname) = &rule.hostname else {
                    continue;
                };
                let app = app_by_host.get(&hostname.to_ascii_lowercase()).copied();
                let access_policies = app
                    .map(|a| {
                        a.policy_ids()
                            .into_iter()
                            .map(|pid| {
                                policy_names
                                    .get(pid.as_str())
                                    .map(|n| (*n).to_string())
                                    .unwrap_or(pid)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let browser_terminal =
                    app.is_some_and(|a| matches!(a.app_type.as_str(), "ssh" | "vnc" | "rdp"));

                state.resources.push(DiscoveredResource {
                    name: alias_from_hostname(hostname, base_domain),
                    hostname: hostname.clone(),
                    service: rule.service.clone(),
                    protocol: infer_protocol(&rule.service),
                    tunnel_id: t.id.clone(),
                    tunnel_name: t.name.clone(),
                    tunnel_status: status.clone(),
                    access_app_id: app.map(|a| a.id.clone()),
                    access_policies,
                    browser_terminal,
                });
            }
        }
    }

    state.resources.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(state)
}

#[derive(Debug, Clone)]
pub struct AddResourceRequest {
    pub name: String,
    pub tunnel: String,
    pub service: String,
    pub hostname: String,
    pub zone_id: String,
    pub base_domain: String,
    /// Opt-in: when false, NO Cloudflare Access app or policy is created.
    pub access: bool,
    pub policies: Vec<String>,
    pub browser_terminal: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddResourceOutcome {
    pub name: String,
    pub hostname: String,
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub dns_record_id: String,
    pub access_app_id: Option<String>,
    pub warnings: Vec<String>,
}

/// Resolve policy names or UUIDs to Cloudflare reusable policy UUIDs.
pub async fn resolve_policy_ids(
    cf: &CloudflareClient,
    refs: &[String],
    browser_terminal: bool,
) -> Result<Vec<String>> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let policies = cf.list_access_policies().await?;
    let mut ids = Vec::with_capacity(refs.len());
    for r in refs {
        let matched = policies
            .iter()
            .find(|p| p.id == *r || p.name.eq_ignore_ascii_case(r))
            .ok_or_else(|| {
                SimaError::Config(format!("reusable Access policy '{r}' not found in account"))
            })?;
        if browser_terminal && !matches!(matched.decision.as_str(), "allow" | "block") {
            return Err(SimaError::Config(format!(
                "browser-rendered terminals only support 'allow' or 'block' policies (policy '{}' has decision '{}')",
                matched.name, matched.decision
            )));
        }
        ids.push(matched.id.clone());
    }
    Ok(ids)
}

/// Orchestrate adding a published resource:
/// 1. Merge ingress rule into tunnel (`PUT /cfd_tunnel/{id}/configurations`)
/// 2. Upsert proxied DNS `CNAME` (`<hostname> -> <tunnel_id>.cfargotunnel.com`)
/// 3. ONLY if `req.access == true`, create the Cloudflare Access self-hosted app.
pub async fn add_resource(
    cf: &CloudflareClient,
    req: &AddResourceRequest,
) -> Result<AddResourceOutcome> {
    let mut warnings = Vec::new();
    if !req.base_domain.is_empty() && is_multi_level_subdomain(&req.hostname, &req.base_domain) {
        warnings.push(format!(
            "hostname '{}' has multiple subdomain levels under '{}'; Cloudflare Universal SSL only covers single-level subdomains (Advanced Certificate required)",
            req.hostname, req.base_domain
        ));
    }

    let tunnel = cf
        .find_tunnel(&req.tunnel)
        .await?
        .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{}' not found", req.tunnel)))?;

    // 1. Update tunnel ingress rules (idempotent replace by hostname)
    let current = cf.get_tunnel_configuration(&tunnel.id).await?;
    let mut rules = current.config.ingress;
    rules.retain(|r| {
        r.hostname
            .as_deref()
            .is_none_or(|h| !h.eq_ignore_ascii_case(&req.hostname))
    });
    rules.push(IngressRule {
        hostname: Some(req.hostname.clone()),
        path: None,
        service: req.service.clone(),
        origin_request: None,
    });
    cf.put_tunnel_configuration(&tunnel.id, rules).await?;

    // 2. Upsert proxied DNS CNAME
    let dns = cf
        .upsert_tunnel_cname(&req.zone_id, &req.hostname, &tunnel.id, None)
        .await?;

    // 3. Opt-in Cloudflare Access
    let access_app_id = if req.access {
        let proto = infer_protocol(&req.service);
        let browser_type = if req.browser_terminal {
            match proto {
                Protocol::Ssh => Some("ssh"),
                Protocol::Rdp => Some("rdp"),
                _ => {
                    return Err(SimaError::Config(
                        "--browser-terminal is only supported for ssh:// or rdp:// resources"
                            .into(),
                    ));
                }
            }
        } else {
            None
        };
        let policy_ids = resolve_policy_ids(cf, &req.policies, req.browser_terminal).await?;
        let app = cf
            .create_access_app(&req.name, &req.hostname, &policy_ids, browser_type)
            .await?;
        Some(app.id)
    } else {
        None
    };

    Ok(AddResourceOutcome {
        name: req.name.clone(),
        hostname: req.hostname.clone(),
        tunnel_id: tunnel.id,
        tunnel_name: tunnel.name,
        dns_record_id: dns.id,
        access_app_id,
        warnings,
    })
}

/// Attach Cloudflare Access protection to an already-published resource.
pub async fn protect_resource(
    cf: &CloudflareClient,
    base_domain: &str,
    resource_name: &str,
    policies: &[String],
    browser_terminal: bool,
) -> Result<AccessApp> {
    let state = discover_live_state(cf, base_domain).await?;
    let res = state
        .resources
        .iter()
        .find(|r| {
            r.name.eq_ignore_ascii_case(resource_name)
                || r.hostname.eq_ignore_ascii_case(resource_name)
        })
        .ok_or_else(|| SimaError::Tunnel(format!("resource '{resource_name}' not found")))?;

    if res.access_app_id.is_some() {
        return Err(SimaError::Config(format!(
            "resource '{}' is already protected by Access app {}",
            res.name,
            res.access_app_id.as_deref().unwrap_or("")
        )));
    }

    let browser_type = if browser_terminal {
        match res.protocol {
            Protocol::Ssh => Some("ssh"),
            Protocol::Rdp => Some("rdp"),
            _ => {
                return Err(SimaError::Config(
                    "--browser-terminal is only supported for ssh:// or rdp:// resources".into(),
                ));
            }
        }
    } else {
        None
    };
    let policy_ids = resolve_policy_ids(cf, policies, browser_terminal).await?;
    cf.create_access_app(&res.name, &res.hostname, &policy_ids, browser_type)
        .await
}

/// Remove Cloudflare Access protection from a resource (leaving ingress + DNS intact).
pub async fn unprotect_resource(
    cf: &CloudflareClient,
    base_domain: &str,
    resource_name: &str,
) -> Result<bool> {
    let state = discover_live_state(cf, base_domain).await?;
    let res = state
        .resources
        .iter()
        .find(|r| {
            r.name.eq_ignore_ascii_case(resource_name)
                || r.hostname.eq_ignore_ascii_case(resource_name)
        })
        .ok_or_else(|| SimaError::Tunnel(format!("resource '{resource_name}' not found")))?;

    if let Some(app_id) = &res.access_app_id {
        cf.delete_access_app(app_id).await?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Remove a resource in reverse order: Access app (if any) -> DNS CNAME -> ingress rule.
pub async fn remove_resource(
    cf: &CloudflareClient,
    zone_id: &str,
    base_domain: &str,
    resource_name: &str,
    keep_dns: bool,
) -> Result<DiscoveredResource> {
    let state = discover_live_state(cf, base_domain).await?;
    let res = state
        .resources
        .into_iter()
        .find(|r| {
            r.name.eq_ignore_ascii_case(resource_name)
                || r.hostname.eq_ignore_ascii_case(resource_name)
        })
        .ok_or_else(|| SimaError::Tunnel(format!("resource '{resource_name}' not found")))?;

    if let Some(app_id) = &res.access_app_id {
        cf.delete_access_app(app_id).await?;
    }
    if !keep_dns && !zone_id.is_empty() {
        let _ = cf.delete_dns_cname(zone_id, &res.hostname).await?;
    }
    let current = cf.get_tunnel_configuration(&res.tunnel_id).await?;
    let mut rules = current.config.ingress;
    rules.retain(|r| {
        r.hostname
            .as_deref()
            .is_none_or(|h| !h.eq_ignore_ascii_case(&res.hostname))
    });
    cf.put_tunnel_configuration(&res.tunnel_id, rules).await?;
    Ok(res)
}

// -----------------------------------------------------------------------------
// Hybrid Manifest: Export, Diff & Apply
// -----------------------------------------------------------------------------

pub fn export_manifest(profile_name: &str, base_domain: &str, live: &LiveState) -> Manifest {
    let vnet_names: HashMap<&str, &str> = live
        .virtual_networks
        .iter()
        .map(|v| (v.id.as_str(), v.name.as_str()))
        .collect();

    let mut policies = BTreeMap::new();
    for p in &live.access_policies {
        let to_yaml = |vals: &[serde_json::Value]| -> Vec<serde_yaml_ng::Value> {
            vals.iter()
                .filter_map(|v| serde_yaml_ng::to_value(v).ok())
                .collect()
        };
        policies.insert(
            p.name.clone(),
            PolicySpec {
                decision: p.decision.clone(),
                include: to_yaml(&p.include),
                require: to_yaml(&p.require),
                exclude: to_yaml(&p.exclude),
            },
        );
    }

    let mut tunnels: BTreeMap<String, TunnelSpec> = BTreeMap::new();
    for t in &live.tunnels {
        let entry = tunnels.entry(t.name.clone()).or_default();
        for r in live.resources.iter().filter(|r| r.tunnel_id == t.id) {
            entry.resources.push(ResourceSpec {
                name: r.name.clone(),
                protocol: r.protocol,
                service: r.service.clone(),
                hostname: Some(r.hostname.clone()),
                local_port: None,
                ssh_user: None,
                access: AccessSpec {
                    enabled: r.is_protected(),
                    policies: r.access_policies.clone(),
                    browser_terminal: r.browser_terminal,
                },
            });
        }
        for route in live.cidr_routes.iter().filter(|c| c.tunnel_id == t.id) {
            entry.cidr_routes.push(CidrRouteSpec {
                network: route.network.clone(),
                virtual_network: route
                    .virtual_network_id
                    .as_deref()
                    .and_then(|id| vnet_names.get(id).map(|n| (*n).to_string())),
                comment: route.comment.clone(),
            });
        }
    }

    Manifest {
        version: 1,
        profile: Some(profile_name.to_string()),
        base_domain: base_domain.to_string(),
        policies,
        tunnels,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyFailure {
    pub kind: String,
    pub target: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub planned: Vec<DiffOp>,
    pub applied: Vec<DiffOp>,
    pub failures: Vec<ApplyFailure>,
}

impl ApplyReport {
    pub fn has_failures(&self) -> bool {
        !self.failures.is_empty()
    }
}

fn yaml_rules_to_json(vals: &[serde_yaml_ng::Value]) -> Vec<serde_json::Value> {
    vals.iter()
        .filter_map(|v| serde_json::to_value(v).ok())
        .collect()
}

fn policy_changed(existing: &AccessPolicy, spec: &PolicySpec) -> bool {
    existing.decision != spec.decision
        || existing.include != yaml_rules_to_json(&spec.include)
        || existing.require != yaml_rules_to_json(&spec.require)
        || existing.exclude != yaml_rules_to_json(&spec.exclude)
}

fn same_policy_set(a: &[String], b: &[String]) -> bool {
    let mut sa: Vec<String> = a.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut sb: Vec<String> = b.iter().map(|s| s.to_ascii_lowercase()).collect();
    sa.sort();
    sb.sort();
    sa == sb
}

pub fn compute_diff(desired: &Manifest, live: &LiveState, prune: bool) -> Vec<DiffOp> {
    let mut ops = Vec::new();

    // 1. Reusable Access Policies (deep diff: decision + include/require/exclude rules)
    let live_policies: HashMap<String, &AccessPolicy> = live
        .access_policies
        .iter()
        .map(|p| (p.name.to_ascii_lowercase(), p))
        .collect();
    for (name, spec) in &desired.policies {
        match live_policies.get(&name.to_ascii_lowercase()) {
            None => ops.push(DiffOp::Create {
                kind: "policy".into(),
                target: name.clone(),
                summary: format!("create reusable Access policy ({})", spec.decision),
            }),
            Some(existing) if policy_changed(existing, spec) => ops.push(DiffOp::Update {
                kind: "policy".into(),
                target: name.clone(),
                summary: format!(
                    "update reusable policy (decision={} include={} require={} exclude={})",
                    spec.decision,
                    spec.include.len(),
                    spec.require.len(),
                    spec.exclude.len()
                ),
            }),
            _ => {}
        }
    }

    // 2. Tunnels, Resources & CIDR routes
    let live_tunnels: HashMap<String, &TunnelSummary> = live
        .tunnels
        .iter()
        .map(|t| (t.name.to_ascii_lowercase(), t))
        .collect();
    let live_res_by_host: HashMap<String, &DiscoveredResource> = live
        .resources
        .iter()
        .map(|r| (r.hostname.to_ascii_lowercase(), r))
        .collect();

    for (tname, tspec) in &desired.tunnels {
        let live_tunnel = live_tunnels.get(&tname.to_ascii_lowercase()).copied();
        if live_tunnel.is_none() {
            ops.push(DiffOp::Create {
                kind: "tunnel".into(),
                target: tname.clone(),
                summary: "create remotely-managed tunnel (config_src: cloudflare)".into(),
            });
        }

        let mut desired_hosts = std::collections::HashSet::new();
        for rspec in &tspec.resources {
            let host = rspec
                .hostname
                .clone()
                .unwrap_or_else(|| format!("{}.{}", rspec.name, desired.base_domain));
            desired_hosts.insert(host.to_ascii_lowercase());
            match live_res_by_host.get(&host.to_ascii_lowercase()) {
                None => ops.push(DiffOp::Create {
                    kind: "resource".into(),
                    target: rspec.name.clone(),
                    summary: format!(
                        "{host} -> {} on {tname} ({})",
                        rspec.service,
                        if rspec.access.enabled {
                            "Access"
                        } else {
                            "Public"
                        }
                    ),
                }),
                Some(existing) => {
                    let policies_differ = rspec.access.enabled
                        && !rspec.access.policies.is_empty()
                        && !same_policy_set(&existing.access_policies, &rspec.access.policies);
                    if existing.service != rspec.service
                        || existing.is_protected() != rspec.access.enabled
                        || existing.browser_terminal != rspec.access.browser_terminal
                        || policies_differ
                    {
                        ops.push(DiffOp::Update {
                            kind: "resource".into(),
                            target: rspec.name.clone(),
                            summary: format!(
                                "sync service={} access={} browser_terminal={}",
                                rspec.service, rspec.access.enabled, rspec.access.browser_terminal
                            ),
                        });
                    }
                }
            }
        }

        let mut desired_cidrs = std::collections::HashSet::new();
        for cidr in &tspec.cidr_routes {
            desired_cidrs.insert(cidr.network.clone());
            let exists = live_tunnel.is_some_and(|lt| {
                live.cidr_routes
                    .iter()
                    .any(|r| r.tunnel_id == lt.id && r.network == cidr.network)
            });
            if !exists {
                ops.push(DiffOp::Create {
                    kind: "cidr_route".into(),
                    target: cidr.network.clone(),
                    summary: format!("route {} via tunnel {tname}", cidr.network),
                });
            }
        }

        // Opt-in `--prune`: flag live resources and CIDR routes on managed tunnels removed from sima.yaml
        if prune && let Some(lt) = live_tunnel {
            for r in live.resources.iter().filter(|r| r.tunnel_id == lt.id) {
                if !desired_hosts.contains(&r.hostname.to_ascii_lowercase()) {
                    ops.push(DiffOp::Delete {
                        kind: "resource".into(),
                        target: r.name.clone(),
                        summary: format!("prune {} from tunnel {tname}", r.hostname),
                    });
                }
            }
            for c in live.cidr_routes.iter().filter(|c| c.tunnel_id == lt.id) {
                if !desired_cidrs.contains(&c.network) {
                    ops.push(DiffOp::Delete {
                        kind: "cidr_route".into(),
                        target: c.network.clone(),
                        summary: format!("prune CIDR {} from tunnel {tname}", c.network),
                    });
                }
            }
        }
    }

    ops
}

pub async fn apply_manifest(
    cf: &CloudflareClient,
    zone_id: &str,
    desired: &Manifest,
    dry_run: bool,
    prune: bool,
) -> Result<ApplyReport> {
    let live = discover_live_state(cf, &desired.base_domain).await?;
    let planned = compute_diff(desired, &live, prune);
    let mut report = ApplyReport {
        dry_run,
        planned: planned.clone(),
        applied: Vec::new(),
        failures: Vec::new(),
    };
    if dry_run || planned.is_empty() {
        return Ok(report);
    }

    // 1. Policies (deep sync)
    let existing_policies = cf.list_access_policies().await.unwrap_or_default();
    for (name, spec) in &desired.policies {
        let include = yaml_rules_to_json(&spec.include);
        let require = yaml_rules_to_json(&spec.require);
        let exclude = yaml_rules_to_json(&spec.exclude);
        if let Some(existing) = existing_policies
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
        {
            if policy_changed(existing, spec) {
                match cf
                    .update_access_policy(
                        &existing.id,
                        name,
                        &spec.decision,
                        include,
                        require,
                        exclude,
                    )
                    .await
                {
                    Ok(_) => report.applied.push(DiffOp::Update {
                        kind: "policy".into(),
                        target: name.clone(),
                        summary: format!("updated policy ({})", spec.decision),
                    }),
                    Err(e) => report.failures.push(ApplyFailure {
                        kind: "policy".into(),
                        target: name.clone(),
                        error: e.to_string(),
                    }),
                }
            }
        } else {
            match cf
                .create_access_policy(name, &spec.decision, include, require, exclude)
                .await
            {
                Ok(_) => report.applied.push(DiffOp::Create {
                    kind: "policy".into(),
                    target: name.clone(),
                    summary: format!("created policy ({})", spec.decision),
                }),
                Err(e) => report.failures.push(ApplyFailure {
                    kind: "policy".into(),
                    target: name.clone(),
                    error: e.to_string(),
                }),
            }
        }
    }

    // 2. Tunnels, Resources & CIDR Routes
    let vnets = cf.list_virtual_networks().await.unwrap_or_default();
    for (tname, tspec) in &desired.tunnels {
        let tunnel_id = match cf.find_tunnel(tname).await {
            Ok(Some(t)) => t.id,
            Ok(None) => match cf.create_tunnel(tname).await {
                Ok(created) => {
                    report.applied.push(DiffOp::Create {
                        kind: "tunnel".into(),
                        target: tname.clone(),
                        summary: format!("created tunnel {}", created.id),
                    });
                    created.id
                }
                Err(e) => {
                    report.failures.push(ApplyFailure {
                        kind: "tunnel".into(),
                        target: tname.clone(),
                        error: e.to_string(),
                    });
                    continue;
                }
            },
            Err(e) => {
                report.failures.push(ApplyFailure {
                    kind: "tunnel".into(),
                    target: tname.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };

        let mut desired_hosts = std::collections::HashSet::new();
        for rspec in &tspec.resources {
            let hostname = rspec
                .hostname
                .clone()
                .unwrap_or_else(|| format!("{}.{}", rspec.name, desired.base_domain));
            desired_hosts.insert(hostname.to_ascii_lowercase());
            let already_protected = live
                .resources
                .iter()
                .find(|r| r.hostname.eq_ignore_ascii_case(&hostname))
                .and_then(|r| r.access_app_id.clone());

            let need_create_access = rspec.access.enabled && already_protected.is_none();
            match add_resource(
                cf,
                &AddResourceRequest {
                    name: rspec.name.clone(),
                    tunnel: tunnel_id.clone(),
                    service: rspec.service.clone(),
                    hostname: hostname.clone(),
                    zone_id: zone_id.to_string(),
                    base_domain: desired.base_domain.clone(),
                    access: need_create_access,
                    policies: rspec.access.policies.clone(),
                    browser_terminal: rspec.access.browser_terminal,
                },
            )
            .await
            {
                Ok(_) => {
                    if !rspec.access.enabled
                        && let Some(app_id) = already_protected
                        && let Err(e) = cf.delete_access_app(&app_id).await
                    {
                        report.failures.push(ApplyFailure {
                            kind: "access_app".into(),
                            target: rspec.name.clone(),
                            error: e.to_string(),
                        });
                        continue;
                    }
                    report.applied.push(DiffOp::Update {
                        kind: "resource".into(),
                        target: rspec.name.clone(),
                        summary: format!("{hostname} -> {}", rspec.service),
                    });
                }
                Err(e) => report.failures.push(ApplyFailure {
                    kind: "resource".into(),
                    target: rspec.name.clone(),
                    error: e.to_string(),
                }),
            }
        }

        let mut desired_cidrs = std::collections::HashSet::new();
        for cidr in &tspec.cidr_routes {
            desired_cidrs.insert(cidr.network.clone());
            let exists = live
                .cidr_routes
                .iter()
                .any(|r| r.tunnel_id == tunnel_id && r.network == cidr.network);
            if !exists {
                let vnet_id = cidr.virtual_network.as_deref().and_then(|vn| {
                    vnets
                        .iter()
                        .find(|v| v.name.eq_ignore_ascii_case(vn) || v.id == vn)
                        .map(|v| v.id.as_str())
                });
                match cf
                    .create_cidr_route(&cidr.network, &tunnel_id, vnet_id, cidr.comment.as_deref())
                    .await
                {
                    Ok(_) => report.applied.push(DiffOp::Create {
                        kind: "cidr_route".into(),
                        target: cidr.network.clone(),
                        summary: format!("routed via {tname}"),
                    }),
                    Err(e) => report.failures.push(ApplyFailure {
                        kind: "cidr_route".into(),
                        target: cidr.network.clone(),
                        error: e.to_string(),
                    }),
                }
            }
        }

        if prune {
            for r in live.resources.iter().filter(|r| r.tunnel_id == tunnel_id) {
                if !desired_hosts.contains(&r.hostname.to_ascii_lowercase()) {
                    match remove_resource(cf, zone_id, &desired.base_domain, &r.name, false).await {
                        Ok(_) => report.applied.push(DiffOp::Delete {
                            kind: "resource".into(),
                            target: r.name.clone(),
                            summary: format!("pruned {}", r.hostname),
                        }),
                        Err(e) => report.failures.push(ApplyFailure {
                            kind: "resource".into(),
                            target: r.name.clone(),
                            error: e.to_string(),
                        }),
                    }
                }
            }
            for c in live.cidr_routes.iter().filter(|c| c.tunnel_id == tunnel_id) {
                if !desired_cidrs.contains(&c.network)
                    && let Some(id) = &c.id
                {
                    match cf.delete_cidr_route(id).await {
                        Ok(()) => report.applied.push(DiffOp::Delete {
                            kind: "cidr_route".into(),
                            target: c.network.clone(),
                            summary: format!("pruned CIDR {}", c.network),
                        }),
                        Err(e) => report.failures.push(ApplyFailure {
                            kind: "cidr_route".into(),
                            target: c.network.clone(),
                            error: e.to_string(),
                        }),
                    }
                }
            }
        }
    }

    Ok(report)
}

/// Look up an optional per-resource `ssh_user` from local `sima.yaml` if present.
pub fn lookup_manifest_ssh_user(path: &Path, resource_or_host: &str) -> Option<String> {
    let manifest = Manifest::load(path).ok()?;
    for tspec in manifest.tunnels.values() {
        for r in &tspec.resources {
            if r.name.eq_ignore_ascii_case(resource_or_host)
                || r.hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(resource_or_host))
            {
                return r.ssh_user.clone();
            }
        }
    }
    None
}

/// Append/update a resource inside a local `sima.yaml` when `--save` is passed.
pub fn save_resource_to_manifest(
    path: &Path,
    profile: &str,
    req: &AddResourceRequest,
    tunnel_name: &str,
    ssh_user: Option<String>,
) -> Result<()> {
    let mut manifest = if path.exists() {
        Manifest::load(path)?
    } else {
        Manifest {
            version: 1,
            profile: Some(profile.to_string()),
            base_domain: req.base_domain.clone(),
            policies: BTreeMap::new(),
            tunnels: BTreeMap::new(),
        }
    };

    let tspec = manifest.tunnels.entry(tunnel_name.to_string()).or_default();
    tspec.resources.retain(|r| r.name != req.name);
    tspec.resources.push(ResourceSpec {
        name: req.name.clone(),
        protocol: infer_protocol(&req.service),
        service: req.service.clone(),
        hostname: Some(req.hostname.clone()),
        local_port: None,
        ssh_user,
        access: AccessSpec {
            enabled: req.access,
            policies: req.policies.clone(),
            browser_terminal: req.browser_terminal,
        },
    });
    manifest.save(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn add_resource_skips_access_when_opt_in_false() {
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_paths);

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
                seen_clone.lock().unwrap().push(format!("{method} {path}"));

                let body = if path.contains("/cfd_tunnel?") {
                    r#"{"success":true,"errors":[],"result":[{"id":"tid-1","name":"edge-1","status":"healthy","config_src":"cloudflare","connections":[]}],"result_info":{"page":1,"total_pages":1}}"#
                } else if path.contains("/configurations") {
                    r#"{"success":true,"errors":[],"result":{"tunnel_id":"tid-1","config":{"ingress":[{"service":"http_status:404"}]}}}"#
                } else if method == "GET" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":[],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "POST" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":{"id":"dns-1","type":"CNAME","name":"status.example.com","content":"tid-1.cfargotunnel.com","proxied":true}}"#
                } else {
                    r#"{"success":true,"errors":[],"result":{}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cf = CloudflareClient::with_base(format!("http://{addr}"), "tok", "acct-1").unwrap();
        let out = add_resource(
            &cf,
            &AddResourceRequest {
                name: "status".into(),
                tunnel: "edge-1".into(),
                service: "http://localhost:8080".into(),
                hostname: "status.example.com".into(),
                zone_id: "zone-1".into(),
                base_domain: "example.com".into(),
                access: false,
                policies: vec![],
                browser_terminal: false,
            },
        )
        .await
        .unwrap();

        assert!(out.access_app_id.is_none());
        let calls = seen_paths.lock().unwrap();
        assert!(!calls.iter().any(|c| c.contains("/access/apps")));
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("PUT ") && c.contains("/configurations"))
        );
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("POST ") && c.contains("/dns_records"))
        );
    }

    #[test]
    fn diff_detects_missing_tunnel_and_public_resource() {
        let yaml = r#"
version: 1
base_domain: example.com
tunnels:
  prod-1:
    resources:
      - name: web
        protocol: http
        service: http://localhost:8080
"#;
        let desired: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let diff = compute_diff(&desired, &LiveState::default(), false);
        assert_eq!(diff.len(), 2);
        assert!(matches!(&diff[0], DiffOp::Create { kind, .. } if kind == "tunnel"));
        assert!(
            matches!(&diff[1], DiffOp::Create { kind, summary, .. } if kind == "resource" && summary.contains("Public"))
        );
    }

    #[test]
    fn deep_diff_detects_policy_rule_changes_and_prune_deletions() {
        let yaml = r#"
version: 1
base_domain: example.com
policies:
  team-devs:
    decision: allow
    include:
      - email_domain:
          domain: new-domain.com
tunnels:
  prod-1:
    resources:
      - name: keep
        protocol: http
        service: http://localhost:8080
"#;
        let desired: Manifest = serde_yaml_ng::from_str(yaml).unwrap();
        let live = LiveState {
            tunnels: vec![TunnelSummary {
                id: "t1".into(),
                name: "prod-1".into(),
                status: Some("healthy".into()),
                config_src: Some("cloudflare".into()),
                created_at: None,
                conns_active_at: None,
                conns_inactive_at: None,
                connections: vec![],
            }],
            access_policies: vec![AccessPolicy {
                id: "p1".into(),
                name: "team-devs".into(),
                decision: "allow".into(),
                include: vec![serde_json::json!({"email_domain": {"domain": "old-domain.com"}})],
                require: vec![],
                exclude: vec![],
                reusable: Some(true),
            }],
            resources: vec![
                DiscoveredResource {
                    name: "keep".into(),
                    hostname: "keep.example.com".into(),
                    service: "http://localhost:8080".into(),
                    protocol: Protocol::Http,
                    tunnel_id: "t1".into(),
                    tunnel_name: "prod-1".into(),
                    tunnel_status: "healthy".into(),
                    access_app_id: None,
                    access_policies: vec![],
                    browser_terminal: false,
                },
                DiscoveredResource {
                    name: "stale".into(),
                    hostname: "stale.example.com".into(),
                    service: "http://localhost:9000".into(),
                    protocol: Protocol::Http,
                    tunnel_id: "t1".into(),
                    tunnel_name: "prod-1".into(),
                    tunnel_status: "healthy".into(),
                    access_app_id: None,
                    access_policies: vec![],
                    browser_terminal: false,
                },
            ],
            ..Default::default()
        };

        // Without prune: only policy rule update is emitted
        let diff_no_prune = compute_diff(&desired, &live, false);
        assert_eq!(diff_no_prune.len(), 1);
        assert!(matches!(&diff_no_prune[0], DiffOp::Update { kind, .. } if kind == "policy"));

        // With prune: stale resource is also marked Delete
        let diff_prune = compute_diff(&desired, &live, true);
        assert_eq!(diff_prune.len(), 2);
        assert!(
            diff_prune
                .iter()
                .any(|op| matches!(op, DiffOp::Delete { kind, target, .. } if kind == "resource" && target == "stale"))
        );
    }

    #[tokio::test]
    async fn add_resource_with_access_creates_app_with_modern_destinations() {
        let captured_app_body = Arc::new(Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured_app_body);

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
                if method == "POST"
                    && path.contains("/access/apps")
                    && let Some((_, body_part)) = req.split_once("\r\n\r\n")
                {
                    *captured_clone.lock().unwrap() = body_part.to_string();
                }

                let body = if path.contains("/cfd_tunnel?") {
                    r#"{"success":true,"errors":[],"result":[{"id":"tid-1","name":"edge-1","status":"healthy","config_src":"cloudflare","connections":[]}],"result_info":{"page":1,"total_pages":1}}"#
                } else if path.contains("/configurations") {
                    r#"{"success":true,"errors":[],"result":{"tunnel_id":"tid-1","config":{"ingress":[{"service":"http_status:404"}]}}}"#
                } else if method == "GET" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":[],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "POST" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":{"id":"dns-1","type":"CNAME","name":"db.example.com","content":"tid-1.cfargotunnel.com","proxied":true}}"#
                } else if path.contains("/access/policies") {
                    r#"{"success":true,"errors":[],"result":[{"id":"pol-1","name":"team-devs","decision":"allow","include":[]}],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "POST" && path.contains("/access/apps") {
                    r#"{"success":true,"errors":[],"result":{"id":"app-99","name":"db","type":"self_hosted","domain":"db.example.com","destinations":[{"type":"public","uri":"db.example.com"}],"policies":[{"id":"pol-1"}]}}"#
                } else {
                    r#"{"success":true,"errors":[],"result":{}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cf = CloudflareClient::with_base(format!("http://{addr}"), "tok", "acct-1").unwrap();
        let out = add_resource(
            &cf,
            &AddResourceRequest {
                name: "db".into(),
                tunnel: "edge-1".into(),
                service: "tcp://localhost:5432".into(),
                hostname: "db.example.com".into(),
                zone_id: "zone-1".into(),
                base_domain: "example.com".into(),
                access: true,
                policies: vec!["team-devs".into()],
                browser_terminal: false,
            },
        )
        .await
        .unwrap();

        assert_eq!(out.access_app_id.as_deref(), Some("app-99"));
        let sent = captured_app_body.lock().unwrap().clone();
        assert!(sent.contains("\"destinations\""));
        assert!(sent.contains("\"uri\":\"db.example.com\""));
        assert!(sent.contains("\"pol-1\""));
    }

    #[tokio::test]
    async fn apply_manifest_reports_partial_failures_and_continues() {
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
                let req_body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");

                let (status_line, body) = if method == "POST" && path.contains("/access/policies") {
                    if req_body.contains("bad-pol") {
                        (
                            "HTTP/1.1 400 Bad Request",
                            r#"{"success":false,"errors":[{"code":1001,"message":"invalid rule"}],"result":null}"#,
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            r#"{"success":true,"errors":[],"result":{"id":"pol-ok","name":"good-pol","decision":"allow","include":[]}}"#,
                        )
                    }
                } else {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"success":true,"errors":[],"result":[],"result_info":{"page":1,"total_pages":1}}"#,
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut policies = BTreeMap::new();
        policies.insert(
            "bad-pol".into(),
            PolicySpec {
                decision: "allow".into(),
                include: vec![],
                require: vec![],
                exclude: vec![],
            },
        );
        policies.insert(
            "good-pol".into(),
            PolicySpec {
                decision: "allow".into(),
                include: vec![],
                require: vec![],
                exclude: vec![],
            },
        );
        let desired = Manifest {
            version: 1,
            profile: Some("prod".into()),
            base_domain: "example.com".into(),
            policies,
            tunnels: BTreeMap::new(),
        };

        let cf = CloudflareClient::with_base(format!("http://{addr}"), "tok", "acct-1").unwrap();
        let report = apply_manifest(&cf, "zone-1", &desired, false, false)
            .await
            .unwrap();
        assert!(report.has_failures());
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].target, "bad-pol");
        assert_eq!(report.applied.len(), 1);
    }
}
