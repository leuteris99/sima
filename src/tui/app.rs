use crate::cfaccess;
use crate::cli::BootstrapFormat;
use crate::cloudflare::derive_tunnel_status;
use crate::config::ResolvedProfile;
use crate::manifest::{DiffOp, Manifest};
use crate::ops::{LiveState, compute_diff};
use crate::ssh::HostKeyPolicy;
use crate::tunnel::ForwardProtocol;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Resources = 0,
    Tunnels = 1,
    Networks = 2,
    Access = 3,
    Manifest = 4,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Resources,
        Tab::Tunnels,
        Tab::Networks,
        Tab::Access,
        Tab::Manifest,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Resources => "[1] Resources",
            Tab::Tunnels => "[2] Tunnels",
            Tab::Networks => "[3] Networks",
            Tab::Access => "[4] Access",
            Tab::Manifest => "[5] Manifest Diff",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewResourceForm {
    pub name: String,
    pub tunnel: String,
    pub service: String,
    pub hostname: String,
    /// Opt-in Cloudflare Access (`false` by default — no policy attached unless enabled).
    pub access_enabled: bool,
    pub policies: String,
    pub focus: usize,
}

impl NewResourceForm {
    pub fn new(default_tunnel: String, base_domain: &str) -> Self {
        Self {
            name: String::new(),
            tunnel: default_tunnel,
            service: "ssh://localhost:22".into(),
            hostname: if base_domain.is_empty() {
                String::new()
            } else {
                format!(".{base_domain}")
            },
            access_enabled: false,
            policies: String::new(),
            focus: 0,
        }
    }

    pub fn active_field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.name),
            1 => Some(&mut self.tunnel),
            2 => Some(&mut self.service),
            3 => Some(&mut self.hostname),
            5 => Some(&mut self.policies),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectResourceForm {
    pub resource_name: String,
    pub hostname: String,
    pub available_policies: Vec<String>,
    pub selected: Vec<bool>,
    pub cursor: usize,
    pub browser_terminal: bool,
    pub manual_policy: String,
}

impl ProtectResourceForm {
    pub fn new(resource_name: String, hostname: String, available_policies: Vec<String>) -> Self {
        let len = available_policies.len();
        let mut selected = vec![false; len];
        if len == 1 {
            selected[0] = true;
        }
        Self {
            resource_name,
            hostname,
            available_policies,
            selected,
            cursor: 0,
            browser_terminal: false,
            manual_policy: String::new(),
        }
    }

    pub fn chosen_policies(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .available_policies
            .iter()
            .zip(self.selected.iter())
            .filter(|&(_, &on)| on)
            .map(|(name, _)| name.clone())
            .collect();
        if out.is_empty() {
            for part in self.manual_policy.split(',') {
                let t = part.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
        out
    }

    pub fn toggle_current(&mut self) {
        if let Some(slot) = self.selected.get_mut(self.cursor) {
            *slot = !*slot;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddCidrRouteForm {
    pub cidr: String,
    pub tunnel: String,
    pub vnet: String,
    pub comment: String,
    pub focus: usize,
}

impl AddCidrRouteForm {
    pub fn new(default_tunnel: String) -> Self {
        Self {
            cidr: "10.0.0.0/24".into(),
            tunnel: default_tunnel,
            vnet: String::new(),
            comment: String::new(),
            focus: 0,
        }
    }

    pub fn active_field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.cidr),
            1 => Some(&mut self.tunnel),
            2 => Some(&mut self.vnet),
            3 => Some(&mut self.comment),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateVnetForm {
    pub name: String,
    pub comment: String,
    pub focus: usize,
}

impl CreateVnetForm {
    pub fn new() -> Self {
        Self {
            name: String::new(),
            comment: String::new(),
            focus: 0,
        }
    }

    pub fn active_field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.name),
            1 => Some(&mut self.comment),
            _ => None,
        }
    }
}

impl Default for CreateVnetForm {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatePolicyForm {
    pub name: String,
    pub decision_idx: usize,
    /// Rule value: email address (contains `@`), email domain, or service token ID (for `non_identity`).
    pub rule_value: String,
    pub focus: usize,
}

impl CreatePolicyForm {
    pub const DECISIONS: [&'static str; 4] = ["allow", "non_identity", "block", "bypass"];

    pub fn new(default_domain: &str) -> Self {
        Self {
            name: String::new(),
            decision_idx: 0,
            rule_value: default_domain.to_string(),
            focus: 0,
        }
    }

    pub fn decision(&self) -> &'static str {
        Self::DECISIONS[self.decision_idx % Self::DECISIONS.len()]
    }

    pub fn cycle_decision(&mut self) {
        self.decision_idx = (self.decision_idx + 1) % Self::DECISIONS.len();
    }

    pub fn active_field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.name),
            2 => Some(&mut self.rule_value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateServiceTokenForm {
    pub name: String,
    pub duration: String,
    pub focus: usize,
}

impl CreateServiceTokenForm {
    pub fn new() -> Self {
        Self {
            name: String::new(),
            duration: "8760h".into(),
            focus: 0,
        }
    }

    pub fn active_field_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            0 => Some(&mut self.name),
            1 => Some(&mut self.duration),
            _ => None,
        }
    }
}

impl Default for CreateServiceTokenForm {
    fn default() -> Self {
        Self::new()
    }
}

/// Action to resume automatically once an in-TUI Cloudflare Access login completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResumeAfterLogin {
    None,
    ConnectRussh {
        hostname: String,
        user: String,
        protected: bool,
        policy: HostKeyPolicy,
    },
    StartForward {
        resource_name: String,
        hostname: String,
        protocol: ForwardProtocol,
        protected: bool,
    },
}

/// Display metadata for a live background `cloudflared access tcp`/`rdp` forward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveForwardSummary {
    pub id: u64,
    pub resource_name: String,
    pub hostname: String,
    pub protocol: &'static str,
    pub local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    Help,
    CommandPalette,
    NewResource(NewResourceForm),
    ProtectResource(ProtectResourceForm),
    ProfileSwitch {
        profiles: Vec<String>,
        selected: usize,
    },
    AddCidrRoute(AddCidrRouteForm),
    CreateVnet(CreateVnetForm),
    CreatePolicy(CreatePolicyForm),
    CreateServiceToken(CreateServiceTokenForm),
    CreateTunnel {
        name: String,
    },
    Bootstrap {
        tunnel: String,
        format: BootstrapFormat,
    },
    ConfirmDelete {
        kind: String,
        target: String,
    },
    VerifyHostKey {
        hostname: String,
        user: String,
        algorithm: String,
        fingerprint: String,
        protected: bool,
    },
    SshAuthPrompt {
        hostname: String,
        user: String,
        protected: bool,
        policy: HostKeyPolicy,
        input: String,
    },
    AccessLogin {
        hostname: String,
        url: Option<String>,
        resume: ResumeAfterLogin,
    },
    Message {
        title: String,
        body: String,
        copy_text: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ListRow {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub protocol: String,
    pub exposure: String,
    pub status: &'static str,
    pub details: Vec<(String, String)>,
}

pub struct App {
    pub profile: ResolvedProfile,
    pub tab: Tab,
    pub selected: usize,
    pub filter: String,
    pub filtering: bool,
    pub modal: Modal,
    pub should_quit: bool,
    pub status_banner: String,
    pub busy_label: Option<String>,
    pub spinner_tick: usize,
    pub prune_manifest: bool,
    pub access_session_label: String,
    pub just_logged_in: HashSet<String>,
    pub active_forwards: Vec<ActiveForwardSummary>,
    pub live: LiveState,
    pub manifest_diff: Vec<DiffOp>,
    pub resources: Vec<ListRow>,
    pub tunnels: Vec<ListRow>,
    pub networks: Vec<ListRow>,
    pub access_items: Vec<ListRow>,
    pub manifest_items: Vec<ListRow>,
}

impl App {
    pub const SPINNER_FRAMES: [&'static str; 10] =
        ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

    pub fn new(profile: ResolvedProfile) -> Self {
        let mut app = Self {
            profile,
            tab: Tab::Resources,
            selected: 0,
            filter: String::new(),
            filtering: false,
            modal: Modal::None,
            should_quit: false,
            status_banner: "Connecting to Cloudflare API...".into(),
            busy_label: None,
            spinner_tick: 0,
            prune_manifest: false,
            access_session_label: "Access: checking".into(),
            just_logged_in: HashSet::new(),
            active_forwards: Vec::new(),
            live: LiveState::default(),
            manifest_diff: Vec::new(),
            resources: Vec::new(),
            tunnels: Vec::new(),
            networks: Vec::new(),
            access_items: Vec::new(),
            manifest_items: Vec::new(),
        };
        app.refresh_access_badge();
        app
    }

    pub fn spinner_glyph(&self) -> &'static str {
        Self::SPINNER_FRAMES[self.spinner_tick % Self::SPINNER_FRAMES.len()]
    }

    pub fn tick_spinner(&mut self) {
        if self.busy_label.is_some() || matches!(self.modal, Modal::AccessLogin { .. }) {
            self.spinner_tick = self.spinner_tick.wrapping_add(1);
        }
    }

    pub fn refresh_access_badge(&mut self) {
        self.access_session_label = match cfaccess::default_store_dir() {
            Some(dir) => match cfaccess::check_cached_tokens(
                &dir,
                &self.profile.config.base_domain,
                chrono::Utc::now(),
            ) {
                cfaccess::AccessState::AppToken { .. } => "Access: App JWT".into(),
                cfaccess::AccessState::OrgToken { .. } => "Access: Org JWT".into(),
                cfaccess::AccessState::LoginRequired => "Access: Logged Out".into(),
            },
            None => "Access: Unknown".into(),
        };
    }

    pub fn rebuild_resource_rows(&mut self) {
        self.resources = self
            .live
            .resources
            .iter()
            .map(|r| {
                let status: &'static str = match r.tunnel_status.as_str() {
                    "healthy" => "healthy",
                    "degraded" => "degraded",
                    _ => "down",
                };
                let access_line = match &r.access_app_id {
                    Some(id) => format!(
                        "Protected ({id}) · policies: {}",
                        if r.access_policies.is_empty() {
                            "none".into()
                        } else {
                            r.access_policies.join(", ")
                        }
                    ),
                    None => "Public — no Access app (opt-in via --access or [a])".into(),
                };
                let active_fwd = self
                    .active_forwards
                    .iter()
                    .find(|f| f.hostname.eq_ignore_ascii_case(&r.hostname));
                let mut details = vec![
                    ("Hostname".into(), r.hostname.clone()),
                    ("Origin Service".into(), r.service.clone()),
                    (
                        "Tunnel".into(),
                        format!("{} ({})", r.tunnel_name, r.tunnel_status),
                    ),
                    ("Exposure".into(), access_line),
                    ("Browser Term".into(), r.browser_terminal.to_string()),
                ];
                if let Some(fwd) = active_fwd {
                    details.push((
                        "Local Forward".into(),
                        format!("127.0.0.1:{} ([c] copy · [f] stop)", fwd.local_port),
                    ));
                }
                let subtitle = match active_fwd {
                    Some(fwd) => format!(
                        "{} · fwd 127.0.0.1:{} · tunnel: {}",
                        r.hostname, fwd.local_port, r.tunnel_name
                    ),
                    None => format!("{} · tunnel: {}", r.hostname, r.tunnel_name),
                };
                ListRow {
                    id: r.hostname.clone(),
                    name: r.name.clone(),
                    subtitle,
                    protocol: if active_fwd.is_some() {
                        format!("{:?}*", r.protocol).to_uppercase()
                    } else {
                        format!("{:?}", r.protocol).to_uppercase()
                    },
                    exposure: if r.is_protected() {
                        "Access".into()
                    } else {
                        "Public".into()
                    },
                    status,
                    details,
                }
            })
            .collect();
    }

    pub fn apply_live_state(&mut self, state: LiveState) {
        self.live = state;
        self.refresh_access_badge();

        // 1. Resources (with live forward annotations)
        self.rebuild_resource_rows();

        // 2. Tunnels
        self.tunnels = self
            .live
            .tunnels
            .iter()
            .map(|t| {
                let status = derive_tunnel_status(t);
                let colos: Vec<String> = t
                    .connections
                    .iter()
                    .filter_map(|c| c.colo_name.clone())
                    .collect();
                let route_count = self
                    .live
                    .tunnel_ingress
                    .get(&t.id)
                    .map(|v| v.iter().filter(|r| r.hostname.is_some()).count())
                    .unwrap_or(0);
                ListRow {
                    id: t.id.clone(),
                    name: t.name.clone(),
                    subtitle: format!(
                        "{} · {} conns · {} routes",
                        t.id,
                        t.connections.len(),
                        route_count
                    ),
                    protocol: format!("{}x", t.connections.len()),
                    exposure: status.into(),
                    status,
                    details: vec![
                        ("Tunnel UUID".into(), t.id.clone()),
                        (
                            "Config Source".into(),
                            t.config_src.clone().unwrap_or_else(|| "unknown".into()),
                        ),
                        ("Status".into(), status.into()),
                        (
                            "Edge Colos".into(),
                            if colos.is_empty() {
                                "none".into()
                            } else {
                                colos.join(", ")
                            },
                        ),
                        ("Published Apps".into(), route_count.to_string()),
                    ],
                }
            })
            .collect();

        // 3. Networks (CIDR routes + VNets)
        self.networks = self
            .live
            .cidr_routes
            .iter()
            .map(|r| ListRow {
                id: r.id.clone().unwrap_or_else(|| r.network.clone()),
                name: r.network.clone(),
                subtitle: format!("tunnel: {}", r.tunnel_id),
                protocol: "CIDR".into(),
                exposure: "WARP".into(),
                status: "healthy",
                details: vec![
                    ("Network CIDR".into(), r.network.clone()),
                    ("Tunnel ID".into(), r.tunnel_id.clone()),
                    (
                        "Virtual Net".into(),
                        r.virtual_network_id
                            .clone()
                            .unwrap_or_else(|| "default".into()),
                    ),
                    ("Comment".into(), r.comment.clone().unwrap_or_default()),
                ],
            })
            .collect();
        for v in &self.live.virtual_networks {
            self.networks.push(ListRow {
                id: v.id.clone(),
                name: format!("vnet: {}", v.name),
                subtitle: v.id.clone(),
                protocol: "VNET".into(),
                exposure: if v.is_default_network {
                    "Default".into()
                } else {
                    "Isolated".into()
                },
                status: "healthy",
                details: vec![
                    ("VNet Name".into(), v.name.clone()),
                    ("VNet ID".into(), v.id.clone()),
                    ("Default".into(), v.is_default_network.to_string()),
                ],
            });
        }

        // 4. Access (Reusable policies + Service Tokens)
        self.access_items = self
            .live
            .access_policies
            .iter()
            .map(|p| ListRow {
                id: p.id.clone(),
                name: p.name.clone(),
                subtitle: format!("Reusable Policy · decision={}", p.decision),
                protocol: p.decision.to_uppercase(),
                exposure: "Policy".into(),
                status: "healthy",
                details: vec![
                    ("Policy ID".into(), p.id.clone()),
                    ("Decision".into(), p.decision.clone()),
                    ("Include rules".into(), p.include.len().to_string()),
                    ("Require rules".into(), p.require.len().to_string()),
                    ("Exclude rules".into(), p.exclude.len().to_string()),
                ],
            })
            .collect();
        for tok in &self.live.service_tokens {
            self.access_items.push(ListRow {
                id: tok.id.clone(),
                name: tok.name.clone(),
                subtitle: format!("client_id: {}", tok.client_id),
                protocol: "TOKEN".into(),
                exposure: "Service".into(),
                status: "healthy",
                details: vec![
                    ("Token ID".into(), tok.id.clone()),
                    ("Client ID".into(), tok.client_id.clone()),
                    (
                        "Expires".into(),
                        tok.expires_at.clone().unwrap_or_else(|| "-".into()),
                    ),
                ],
            });
        }

        // 5. Hybrid Manifest diff (`sima.yaml` if present)
        self.recompute_manifest_diff();
        self.status_banner = if self.live.warnings.is_empty() {
            format!(
                "Synced · {} resources · {} tunnels",
                self.resources.len(),
                self.tunnels.len()
            )
        } else {
            format!("Synced with warning: {}", self.live.warnings[0])
        };
        self.clamp_selection();
    }

    pub fn recompute_manifest_diff(&mut self) {
        let path = Path::new("sima.yaml");
        if !path.exists() {
            self.manifest_diff.clear();
            self.manifest_items = vec![ListRow {
                id: "none".into(),
                name: "No sima.yaml in workspace".into(),
                subtitle: "Press [e] to export live Cloudflare state to sima.yaml".into(),
                protocol: "HYBRID".into(),
                exposure: "Optional".into(),
                status: "healthy",
                details: vec![
                    ("File".into(), "sima.yaml (not found)".into()),
                    (
                        "Tip".into(),
                        "Press [e] or run `sima export -o sima.yaml`".into(),
                    ),
                ],
            }];
            return;
        }

        match Manifest::load(path) {
            Ok(desired) => {
                self.manifest_diff = compute_diff(&desired, &self.live, self.prune_manifest);
                if self.manifest_diff.is_empty() {
                    self.manifest_items = vec![ListRow {
                        id: "synced".into(),
                        name: "In sync with sima.yaml".into(),
                        subtitle: format!(
                            "0 drift between live Cloudflare state and sima.yaml (prune={})",
                            self.prune_manifest
                        ),
                        protocol: "SYNCED".into(),
                        exposure: "Clean".into(),
                        status: "healthy",
                        details: vec![
                            ("File".into(), "sima.yaml".into()),
                            ("Prune Mode".into(), self.prune_manifest.to_string()),
                            ("Drift".into(), "0 changes".into()),
                        ],
                    }];
                } else {
                    self.manifest_items = self
                        .manifest_diff
                        .iter()
                        .map(|op| match op {
                            DiffOp::Create {
                                kind,
                                target,
                                summary,
                            } => ListRow {
                                id: target.clone(),
                                name: format!("+ {kind}: {target}"),
                                subtitle: summary.clone(),
                                protocol: "CREATE".into(),
                                exposure: "Drift".into(),
                                status: "healthy",
                                details: vec![
                                    ("Action".into(), "Create".into()),
                                    ("Target".into(), target.clone()),
                                    ("Details".into(), summary.clone()),
                                ],
                            },
                            DiffOp::Update {
                                kind,
                                target,
                                summary,
                            } => ListRow {
                                id: target.clone(),
                                name: format!("~ {kind}: {target}"),
                                subtitle: summary.clone(),
                                protocol: "UPDATE".into(),
                                exposure: "Drift".into(),
                                status: "degraded",
                                details: vec![
                                    ("Action".into(), "Update".into()),
                                    ("Target".into(), target.clone()),
                                    ("Details".into(), summary.clone()),
                                ],
                            },
                            DiffOp::Delete {
                                kind,
                                target,
                                summary,
                            } => ListRow {
                                id: target.clone(),
                                name: format!("- {kind}: {target}"),
                                subtitle: summary.clone(),
                                protocol: "DELETE".into(),
                                exposure: "Drift".into(),
                                status: "down",
                                details: vec![
                                    ("Action".into(), "Delete".into()),
                                    ("Target".into(), target.clone()),
                                    ("Details".into(), summary.clone()),
                                ],
                            },
                        })
                        .collect();
                }
            }
            Err(e) => {
                self.manifest_items = vec![ListRow {
                    id: "err".into(),
                    name: "sima.yaml parse error".into(),
                    subtitle: e.to_string(),
                    protocol: "ERROR".into(),
                    exposure: "Invalid".into(),
                    status: "down",
                    details: vec![("Error".into(), e.to_string())],
                }];
            }
        }
    }

    pub fn active_rows(&self) -> Vec<&ListRow> {
        let src = match self.tab {
            Tab::Resources => &self.resources,
            Tab::Tunnels => &self.tunnels,
            Tab::Networks => &self.networks,
            Tab::Access => &self.access_items,
            Tab::Manifest => &self.manifest_items,
        };
        if self.filter.is_empty() {
            return src.iter().collect();
        }
        let needle = self.filter.to_ascii_lowercase();
        src.iter()
            .filter(|r| {
                r.name.to_ascii_lowercase().contains(&needle)
                    || r.subtitle.to_ascii_lowercase().contains(&needle)
                    || r.protocol.to_ascii_lowercase().contains(&needle)
                    || r.exposure.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }

    pub fn selected_row(&self) -> Option<ListRow> {
        self.active_rows().get(self.selected).cloned().cloned()
    }

    pub fn select_tab(&mut self, index: usize) {
        if let Some(&tab) = Tab::ALL.get(index) {
            self.tab = tab;
            self.selected = 0;
        }
    }

    pub fn next_tab(&mut self) {
        let next = (self.tab as usize + 1) % Tab::ALL.len();
        self.select_tab(next);
    }

    pub fn prev_tab(&mut self) {
        let prev = (self.tab as usize + Tab::ALL.len() - 1) % Tab::ALL.len();
        self.select_tab(prev);
    }

    pub fn move_selection(&mut self, delta: isize) {
        let len = self.active_rows().len();
        if len == 0 {
            self.selected = 0;
            return;
        }
        let next = (self.selected as isize + delta).rem_euclid(len as isize) as usize;
        self.selected = next;
    }

    pub fn clamp_selection(&mut self) {
        let len = self.active_rows().len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected >= len {
            self.selected = len - 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileConfig;

    #[test]
    fn new_resource_form_defaults_access_off() {
        let form = NewResourceForm::new("prod-1".into(), "example.com");
        assert!(!form.access_enabled);
        assert_eq!(form.tunnel, "prod-1");
    }

    #[test]
    fn protect_resource_form_multiselect_and_fallback() {
        let mut form = ProtectResourceForm::new(
            "ssh-prod".into(),
            "ssh.example.com".into(),
            vec!["allow-eng".into(), "allow-sre".into()],
        );
        assert!(form.chosen_policies().is_empty());
        form.toggle_current();
        form.cursor = 1;
        form.toggle_current();
        assert_eq!(form.chosen_policies(), vec!["allow-eng", "allow-sre"]);

        // Manual fallback when no checkboxes are selected
        form.selected = vec![false, false];
        form.manual_policy = "allow-ops, allow-ci".into();
        assert_eq!(form.chosen_policies(), vec!["allow-ops", "allow-ci"]);
    }

    #[test]
    fn app_starts_on_resources_tab() {
        let app = App::new(ResolvedProfile {
            name: "default".into(),
            config: ProfileConfig::default(),
            api_token_source: crate::config::SecretSource::Missing,
            service_token_source: crate::config::SecretSource::Missing,
        });
        assert_eq!(app.tab, Tab::Resources);
        assert!(!app.prune_manifest);
    }
}
