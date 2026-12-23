use crate::cloudflare::{CloudflareClient, IngressRule, is_multi_level_subdomain};
use crate::error::{Result, SimaError};
use crate::manifest::Protocol;
use crate::ops::{infer_protocol, resolve_policy_ids};
use chrono::{DateTime, Utc};
use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// Maximum time to wait for `cloudflared` to register a Quick or Managed tunnel.
pub const SHARE_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedTarget {
    pub service: String,
    pub is_http: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareMode {
    Quick,
    Managed,
}

impl ShareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Managed => "managed",
        }
    }
}

/// Normalize a user-supplied share target (`3000`, `127.0.0.1:8080`, `https://localhost:8443`,
/// `ssh://localhost:22`, `tcp://10.0.0.5:5432`, `rdp://localhost:3389`, etc.).
pub fn normalize_target(raw: &str) -> Result<NormalizedTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SimaError::Config("share target cannot be empty".into()));
    }

    if let Ok(port) = trimmed.parse::<u16>() {
        if port == 0 {
            return Err(SimaError::Config("port must be between 1 and 65535".into()));
        }
        return Ok(NormalizedTarget {
            service: format!("http://localhost:{port}"),
            is_http: true,
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(NormalizedTarget {
            service: trimmed.to_string(),
            is_http: true,
        });
    }

    if lower.starts_with("ssh://")
        || lower.starts_with("tcp://")
        || lower.starts_with("rdp://")
        || lower.starts_with("smb://")
        || lower.starts_with("unix:")
        || lower.starts_with("unix+tls:")
    {
        return Ok(NormalizedTarget {
            service: trimmed.to_string(),
            is_http: false,
        });
    }

    if trimmed.contains(':') && !trimmed.contains("://") {
        return Ok(NormalizedTarget {
            service: format!("http://{trimmed}"),
            is_http: true,
        });
    }

    Err(SimaError::Config(format!(
        "unsupported share target '{raw}' (expected port like `3000`, `host:port`, or URL like `http://localhost:3000`, `ssh://localhost:22`, `tcp://10.0.0.5:5432`)"
    )))
}

/// Decide between zero-auth Quick Tunnel (`*.trycloudflare.com`) and Ephemeral Managed Tunnel.
pub fn resolve_share_mode(
    target: &NormalizedTarget,
    force_quick: bool,
    force_managed: bool,
    has_hostname: bool,
    access_enabled: bool,
) -> Result<ShareMode> {
    if force_quick && force_managed {
        return Err(SimaError::Config(
            "cannot combine `--quick` and `--managed`".into(),
        ));
    }
    if force_quick {
        if !target.is_http {
            return Err(SimaError::Config(
                "`--quick` (trycloudflare.com) only supports HTTP/HTTPS targets; omit `--quick` or pass `--managed` for TCP/SSH/RDP"
                    .into(),
            ));
        }
        if has_hostname {
            return Err(SimaError::Config(
                "`--quick` cannot be combined with `--hostname`; remove `--quick` to use an ephemeral managed tunnel"
                    .into(),
            ));
        }
        if access_enabled {
            return Err(SimaError::Config(
                "`--quick` cannot be combined with `--access`; remove `--quick` to use an ephemeral managed tunnel"
                    .into(),
            ));
        }
        return Ok(ShareMode::Quick);
    }

    if force_managed || has_hostname || access_enabled || !target.is_http {
        Ok(ShareMode::Managed)
    } else {
        Ok(ShareMode::Quick)
    }
}

/// Extract a `https://<slug>.trycloudflare.com` URL from `cloudflared` log output.
pub fn extract_trycloudflare_url(line: &str) -> Option<&str> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | '<' | '>' | ')'))
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    let host = candidate.strip_prefix("https://")?;
    if host.ends_with(".trycloudflare.com") && host.len() > ".trycloudflare.com".len() {
        Some(candidate)
    } else {
        None
    }
}

/// Detect whether `cloudflared tunnel run` has registered at least one edge connection.
pub fn is_tunnel_registered(line: &str) -> bool {
    line.to_ascii_lowercase()
        .contains("registered tunnel connection")
}

/// Build `cloudflared tunnel --no-autoupdate --url <service>` for Quick Tunnels.
pub fn build_quick_command(service: &str) -> Command {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--no-autoupdate", "--url", service]);
    cmd
}

/// Build `cloudflared tunnel --no-autoupdate run` passing `TUNNEL_TOKEN` strictly via env var
/// (never CLI argv, keeping secrets out of `ps`).
pub fn build_managed_run_command(token: &str) -> Command {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--no-autoupdate", "run"]);
    cmd.env("TUNNEL_TOKEN", token);
    cmd
}

/// Generate a short lowercase hex suffix for ephemeral tunnel/hostname names.
pub fn generate_short_id() -> String {
    let mut hasher = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    format!("{:08x}", (hasher.finish() & 0xffff_ffff) as u32)
}

fn push_tail(tail: &mut Vec<String>, line: String) {
    if tail.len() >= 12 {
        tail.remove(0);
    }
    tail.push(line);
}

// -----------------------------------------------------------------------------
// Mode 1: Zero-Auth Quick Tunnel (`*.trycloudflare.com`)
// -----------------------------------------------------------------------------

pub struct QuickTunnel {
    child: Child,
    pub public_url: String,
    pub hostname: String,
}

impl QuickTunnel {
    pub async fn start(service: &str) -> Result<Self> {
        let mut cmd = build_quick_command(service);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SimaError::CloudflaredMissing
            } else {
                SimaError::Io(e)
            }
        })?;

        let mut lines_out = child.stdout.take().map(|s| BufReader::new(s).lines());
        let mut lines_err = child.stderr.take().map(|s| BufReader::new(s).lines());
        let mut tail = Vec::<String>::new();
        let deadline = Instant::now() + SHARE_STARTUP_TIMEOUT;

        let url = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(SimaError::Tunnel(format!(
                    "timed out waiting for trycloudflare.com URL after {}s: {}",
                    SHARE_STARTUP_TIMEOUT.as_secs(),
                    tail.join(" | ")
                )));
            }

            let step = tokio::time::timeout(remaining, async {
                tokio::select! {
                    res = async {
                        match lines_err.as_mut() {
                            Some(r) => r.next_line().await,
                            None => std::future::pending().await,
                        }
                    } => StreamEvent::ErrLine(res),
                    res = async {
                        match lines_out.as_mut() {
                            Some(r) => r.next_line().await,
                            None => std::future::pending().await,
                        }
                    } => StreamEvent::OutLine(res),
                    st = child.wait() => StreamEvent::Exited(st),
                }
            })
            .await;

            match step {
                Err(_) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    return Err(SimaError::Tunnel(format!(
                        "timed out waiting for trycloudflare.com URL after {}s: {}",
                        SHARE_STARTUP_TIMEOUT.as_secs(),
                        tail.join(" | ")
                    )));
                }
                Ok(StreamEvent::ErrLine(Ok(Some(line)))) => {
                    if let Some(u) = extract_trycloudflare_url(&line) {
                        break u.to_string();
                    }
                    push_tail(&mut tail, line);
                }
                Ok(StreamEvent::ErrLine(_)) => lines_err = None,
                Ok(StreamEvent::OutLine(Ok(Some(line)))) => {
                    if let Some(u) = extract_trycloudflare_url(&line) {
                        break u.to_string();
                    }
                    push_tail(&mut tail, line);
                }
                Ok(StreamEvent::OutLine(_)) => lines_out = None,
                Ok(StreamEvent::Exited(st)) => {
                    let status = st?;
                    return Err(SimaError::Tunnel(format!(
                        "cloudflared quick tunnel exited early ({status}): {}",
                        tail.join(" | ")
                    )));
                }
            }
        };

        // Drain remaining pipes so cloudflared never blocks on full stdout/stderr buffers.
        drain_lines_bg(lines_out);
        drain_lines_bg(lines_err);

        let hostname = url.strip_prefix("https://").unwrap_or(&url).to_string();
        Ok(Self {
            child,
            public_url: url,
            hostname,
        })
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        Ok(self.child.wait().await?)
    }

    pub async fn close(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for QuickTunnel {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

enum StreamEvent {
    OutLine(std::io::Result<Option<String>>),
    ErrLine(std::io::Result<Option<String>>),
    Exited(std::io::Result<std::process::ExitStatus>),
}

fn drain_lines_bg<R>(lines: Option<tokio::io::Lines<BufReader<R>>>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    if let Some(mut reader) = lines {
        tokio::spawn(async move { while let Ok(Some(_)) = reader.next_line().await {} });
    }
}

// -----------------------------------------------------------------------------
// Mode 2: Ephemeral Managed Tunnel + Lease File + Crash GC
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralLease {
    pub tunnel_id: String,
    pub tunnel_name: String,
    pub hostname: String,
    pub zone_id: String,
    pub access_app_id: Option<String>,
    pub profile: String,
    pub pid: u32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct EphemeralShareRequest {
    pub service: String,
    pub is_http: bool,
    pub hostname: Option<String>,
    pub base_domain: String,
    pub zone_id: String,
    pub profile_name: String,
    /// Opt-in Cloudflare Access protection (`false` by default).
    pub access: bool,
    pub policies: Vec<String>,
    pub browser_terminal: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct GcReport {
    pub cleaned: Vec<String>,
    pub skipped_alive: usize,
    pub failures: Vec<String>,
}

pub fn default_lease_dir() -> Result<PathBuf> {
    let dirs = ProjectDirs::from("dev", "sima", "sima")
        .ok_or_else(|| SimaError::Config("could not determine XDG config directory".into()))?;
    Ok(dirs.config_dir().join("leases"))
}

pub fn lease_file_path(lease_dir: &Path, tunnel_id: &str) -> PathBuf {
    lease_dir.join(format!("{tunnel_id}.json"))
}

pub fn save_lease(lease_dir: &Path, lease: &EphemeralLease) -> Result<PathBuf> {
    std::fs::create_dir_all(lease_dir)?;
    let path = lease_file_path(lease_dir, &lease.tunnel_id);
    let json = serde_json::to_string_pretty(lease)?;
    std::fs::write(&path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Count stale local ephemeral tunnel leases (PID no longer running) for `sima doctor`.
pub fn count_stale_leases(lease_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(lease_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .filter(|e| {
            std::fs::read_to_string(e.path())
                .ok()
                .and_then(|s| serde_json::from_str::<EphemeralLease>(&s).ok())
                .is_some_and(|lease| !is_pid_alive(lease.pid))
        })
        .count()
}

fn is_not_found_api_err(err: &SimaError) -> bool {
    matches!(err, SimaError::CloudflareApi { status: 404, .. })
}

/// Reverse-order Cloudflare cleanup for an ephemeral tunnel lease:
/// Access app (if created) -> DNS CNAME -> Tunnel (force cleanup connections + delete) -> local lease file.
/// Returns a list of non-fatal cleanup error messages (empty when completely clean).
pub async fn cleanup_lease(
    cf: &CloudflareClient,
    lease: &EphemeralLease,
    lease_path: Option<&Path>,
) -> Vec<String> {
    let mut errors = Vec::new();

    if let Some(app_id) = &lease.access_app_id
        && let Err(e) = cf.delete_access_app(app_id).await
        && !is_not_found_api_err(&e)
    {
        errors.push(format!("delete access app {app_id}: {e}"));
    }

    if !lease.zone_id.is_empty()
        && let Err(e) = cf.delete_dns_cname(&lease.zone_id, &lease.hostname).await
        && !is_not_found_api_err(&e)
    {
        errors.push(format!("delete DNS CNAME {}: {e}", lease.hostname));
    }

    if let Err(e) = cf.delete_tunnel(&lease.tunnel_id, true).await
        && !is_not_found_api_err(&e)
    {
        errors.push(format!("delete tunnel {}: {e}", lease.tunnel_id));
    }

    if errors.is_empty()
        && let Some(path) = lease_path
    {
        let _ = std::fs::remove_file(path);
    }

    errors
}

/// Reap orphaned ephemeral tunnels left behind by crashed or `SIGKILL`'d runs.
pub async fn gc_stale_leases(
    cf: &CloudflareClient,
    profile_name: &str,
    lease_dir: &Path,
) -> Result<GcReport> {
    let mut report = GcReport::default();
    let entries = match std::fs::read_dir(lease_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(SimaError::Io(e)),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(lease) = serde_json::from_str::<EphemeralLease>(&raw) else {
            continue;
        };
        if !profile_name.is_empty() && !lease.profile.is_empty() && lease.profile != profile_name {
            continue;
        }
        if is_pid_alive(lease.pid) {
            report.skipped_alive += 1;
            continue;
        }

        let errs = cleanup_lease(cf, &lease, Some(&path)).await;
        if errs.is_empty() {
            report
                .cleaned
                .push(format!("{} ({})", lease.hostname, lease.tunnel_name));
        } else {
            report.failures.push(format!(
                "{} ({}): {}",
                lease.hostname,
                lease.tunnel_name,
                errs.join("; ")
            ));
        }
    }

    Ok(report)
}

/// Provision an ephemeral Cloudflare Tunnel + ingress + DNS CNAME + optional Access app,
/// persisting a lease file for crash recovery.
pub async fn provision_ephemeral_resources(
    cf: &CloudflareClient,
    req: &EphemeralShareRequest,
    lease_dir: &Path,
) -> Result<(EphemeralLease, PathBuf, String, Vec<String>)> {
    if req.zone_id.is_empty() {
        return Err(SimaError::Config(
            "zone_id is required for ephemeral managed tunnels (set SIMA_CF_ZONE_ID or run `sima init`)"
                .into(),
        ));
    }

    let short_id = generate_short_id();
    let tunnel_name = format!("sima-tmp-{short_id}");

    let hostname = match req
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) if h.contains('.') => h.to_string(),
        Some(h) if !req.base_domain.is_empty() => format!("{h}.{}", req.base_domain),
        Some(h) => {
            return Err(SimaError::Config(format!(
                "cannot expand hostname '{h}': configure base_domain or pass a FQDN"
            )));
        }
        None if !req.base_domain.is_empty() => format!("tmp-{short_id}.{}", req.base_domain),
        None => {
            return Err(SimaError::Config(
                "base_domain is required when `--hostname` is omitted for a managed share (set base_domain or pass `--hostname`)"
                    .into(),
            ));
        }
    };

    let mut warnings = Vec::new();
    if !req.base_domain.is_empty() && is_multi_level_subdomain(&hostname, &req.base_domain) {
        warnings.push(format!(
            "hostname '{hostname}' has multiple subdomain levels under '{}'; Cloudflare Universal SSL only covers single-level subdomains",
            req.base_domain
        ));
    }

    // Validate Access policies & browser-terminal compatibility before creating any Cloudflare objects.
    let browser_type = if req.access && req.browser_terminal {
        match infer_protocol(&req.service) {
            Protocol::Ssh => Some("ssh"),
            Protocol::Rdp => Some("rdp"),
            _ => {
                return Err(SimaError::Config(
                    "--browser-terminal is only supported for ssh:// or rdp:// targets".into(),
                ));
            }
        }
    } else {
        None
    };
    let policy_ids = if req.access {
        resolve_policy_ids(cf, &req.policies, req.browser_terminal).await?
    } else {
        Vec::new()
    };

    // 1. Create remotely-managed tunnel
    let created = cf.create_tunnel(&tunnel_name).await?;
    let mut lease = EphemeralLease {
        tunnel_id: created.id.clone(),
        tunnel_name: created.name.clone(),
        hostname: hostname.clone(),
        zone_id: req.zone_id.clone(),
        access_app_id: None,
        profile: req.profile_name.clone(),
        pid: std::process::id(),
        created_at: Utc::now(),
    };
    let lease_path = save_lease(lease_dir, &lease)?;

    let setup: Result<String> = async {
        let token = match created.token {
            Some(t) if !t.is_empty() => t,
            _ => cf.get_tunnel_token(&lease.tunnel_id).await?,
        };

        // 2. Push single ingress rule (normalize_ingress appends http_status:404)
        cf.put_tunnel_configuration(
            &lease.tunnel_id,
            vec![IngressRule {
                hostname: Some(hostname.clone()),
                path: None,
                service: req.service.clone(),
                origin_request: None,
            }],
        )
        .await?;

        // 3. Upsert proxied DNS CNAME
        cf.upsert_tunnel_cname(
            &req.zone_id,
            &hostname,
            &lease.tunnel_id,
            Some("Managed by sima (ephemeral)"),
        )
        .await?;

        // 4. Opt-in Cloudflare Access App (ONLY when `--access` is passed)
        if req.access {
            let app = cf
                .create_access_app(&tunnel_name, &hostname, &policy_ids, browser_type)
                .await?;
            lease.access_app_id = Some(app.id);
            let _ = save_lease(lease_dir, &lease);
        }

        Ok(token)
    }
    .await;

    match setup {
        Ok(token) => Ok((lease, lease_path, token, warnings)),
        Err(err) => {
            let _ = cleanup_lease(cf, &lease, Some(&lease_path)).await;
            Err(err)
        }
    }
}

pub struct EphemeralTunnel {
    child: Child,
    pub lease: EphemeralLease,
    pub lease_path: PathBuf,
    pub public_url: String,
    pub warnings: Vec<String>,
}

impl EphemeralTunnel {
    pub async fn start(
        cf: &CloudflareClient,
        req: &EphemeralShareRequest,
        lease_dir: &Path,
    ) -> Result<Self> {
        let (lease, lease_path, token, warnings) =
            provision_ephemeral_resources(cf, req, lease_dir).await?;

        let mut cmd = build_managed_run_command(&token);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = cleanup_lease(cf, &lease, Some(&lease_path)).await;
                return Err(if e.kind() == std::io::ErrorKind::NotFound {
                    SimaError::CloudflaredMissing
                } else {
                    SimaError::Io(e)
                });
            }
        };

        let mut lines_out = child.stdout.take().map(|s| BufReader::new(s).lines());
        let mut lines_err = child.stderr.take().map(|s| BufReader::new(s).lines());
        let mut tail = Vec::<String>::new();
        let deadline = Instant::now() + SHARE_STARTUP_TIMEOUT;

        let ready_res: Result<()> = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(SimaError::Tunnel(format!(
                    "timed out waiting for ephemeral tunnel '{}' to register after {}s: {}",
                    lease.tunnel_name,
                    SHARE_STARTUP_TIMEOUT.as_secs(),
                    tail.join(" | ")
                )));
            }

            let step = tokio::time::timeout(remaining, async {
                tokio::select! {
                    res = async {
                        match lines_err.as_mut() {
                            Some(r) => r.next_line().await,
                            None => std::future::pending().await,
                        }
                    } => StreamEvent::ErrLine(res),
                    res = async {
                        match lines_out.as_mut() {
                            Some(r) => r.next_line().await,
                            None => std::future::pending().await,
                        }
                    } => StreamEvent::OutLine(res),
                    st = child.wait() => StreamEvent::Exited(st),
                }
            })
            .await;

            match step {
                Err(_) => {
                    break Err(SimaError::Tunnel(format!(
                        "timed out waiting for ephemeral tunnel '{}' to register after {}s: {}",
                        lease.tunnel_name,
                        SHARE_STARTUP_TIMEOUT.as_secs(),
                        tail.join(" | ")
                    )));
                }
                Ok(StreamEvent::ErrLine(Ok(Some(line)))) => {
                    if is_tunnel_registered(&line) {
                        break Ok(());
                    }
                    push_tail(&mut tail, line);
                }
                Ok(StreamEvent::ErrLine(_)) => lines_err = None,
                Ok(StreamEvent::OutLine(Ok(Some(line)))) => {
                    if is_tunnel_registered(&line) {
                        break Ok(());
                    }
                    push_tail(&mut tail, line);
                }
                Ok(StreamEvent::OutLine(_)) => lines_out = None,
                Ok(StreamEvent::Exited(st)) => {
                    let status = st?;
                    break Err(SimaError::Tunnel(format!(
                        "cloudflared exited before registering tunnel ({status}): {}",
                        tail.join(" | ")
                    )));
                }
            }
        };

        if let Err(err) = ready_res {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = cleanup_lease(cf, &lease, Some(&lease_path)).await;
            return Err(err);
        }

        drain_lines_bg(lines_out);
        drain_lines_bg(lines_err);

        let public_url = if req.is_http {
            format!("https://{}", lease.hostname)
        } else {
            let scheme = req
                .service
                .split_once("://")
                .map(|(s, _)| s)
                .unwrap_or("tcp");
            format!("{scheme}://{}", lease.hostname)
        };

        Ok(Self {
            child,
            lease,
            lease_path,
            public_url,
            warnings,
        })
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        Ok(self.child.wait().await?)
    }

    pub async fn close(mut self, cf: &CloudflareClient) -> Vec<String> {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        cleanup_lease(cf, &self.lease, Some(&self.lease_path)).await
    }
}

impl Drop for EphemeralTunnel {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

// -----------------------------------------------------------------------------
// Shared Termination Signal & Wrapped Child Command Runner
// -----------------------------------------------------------------------------

/// Wait for `Ctrl+C` (`SIGINT`) or `SIGTERM` (on Unix).
pub async fn wait_for_termination() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapOutcome {
    /// Wrapped child command exited on its own with this status code.
    ChildExited(i32),
    /// User sent Ctrl+C / SIGTERM.
    Interrupted,
    /// Underlying tunnel/forwarder process exited unexpectedly before the child command finished.
    TunnelExited,
}

/// Run a wrapped command (`-- <cmd...>`) while a tunnel/forwarder is active, injecting
/// `env_vars` and racing child completion against `SIGINT`/`SIGTERM` and tunnel exit.
pub async fn run_wrapped_command<F>(
    command: &[String],
    env_vars: &[(&str, &str)],
    tunnel_wait: F,
) -> Result<WrapOutcome>
where
    F: std::future::Future<Output = Result<std::process::ExitStatus>>,
{
    let Some((program, args)) = command.split_first() else {
        return Err(SimaError::Config("wrapped command cannot be empty".into()));
    };

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in env_vars {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| SimaError::Config(format!("failed to start command '{program}': {e}")))?;

    tokio::select! {
        status = child.wait() => {
            let code = status?.code().unwrap_or(1);
            Ok(WrapOutcome::ChildExited(code))
        }
        _ = wait_for_termination() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Ok(WrapOutcome::Interrupted)
        }
        _ = tunnel_wait => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Ok(WrapOutcome::TunnelExited)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn normalizes_ports_hosts_and_schemes() {
        assert_eq!(
            normalize_target("3000").unwrap(),
            NormalizedTarget {
                service: "http://localhost:3000".into(),
                is_http: true
            }
        );
        assert_eq!(
            normalize_target("127.0.0.1:8080").unwrap(),
            NormalizedTarget {
                service: "http://127.0.0.1:8080".into(),
                is_http: true
            }
        );
        assert_eq!(
            normalize_target("https://localhost:8443").unwrap(),
            NormalizedTarget {
                service: "https://localhost:8443".into(),
                is_http: true
            }
        );
        assert_eq!(
            normalize_target("ssh://localhost:22").unwrap(),
            NormalizedTarget {
                service: "ssh://localhost:22".into(),
                is_http: false
            }
        );
        assert_eq!(
            normalize_target("tcp://10.0.0.5:5432").unwrap(),
            NormalizedTarget {
                service: "tcp://10.0.0.5:5432".into(),
                is_http: false
            }
        );
        assert!(normalize_target("0").is_err());
        assert!(normalize_target("   ").is_err());
    }

    #[test]
    fn resolves_quick_vs_managed_mode_and_rejects_conflicts() {
        let http = normalize_target("3000").unwrap();
        let ssh = normalize_target("ssh://localhost:22").unwrap();

        assert_eq!(
            resolve_share_mode(&http, false, false, false, false).unwrap(),
            ShareMode::Quick
        );
        assert_eq!(
            resolve_share_mode(&http, false, true, false, false).unwrap(),
            ShareMode::Managed
        );
        assert_eq!(
            resolve_share_mode(&http, false, false, true, false).unwrap(),
            ShareMode::Managed
        );
        assert_eq!(
            resolve_share_mode(&http, false, false, false, true).unwrap(),
            ShareMode::Managed
        );
        assert_eq!(
            resolve_share_mode(&ssh, false, false, false, false).unwrap(),
            ShareMode::Managed
        );

        assert!(resolve_share_mode(&ssh, true, false, false, false).is_err());
        assert!(resolve_share_mode(&http, true, false, true, false).is_err());
        assert!(resolve_share_mode(&http, true, false, false, true).is_err());
        assert!(resolve_share_mode(&http, true, true, false, false).is_err());
    }

    #[test]
    fn extracts_trycloudflare_url_from_box_output() {
        let line = "2026-12-02T10:00:00Z INF |  https://bright-forest-42.trycloudflare.com  |";
        assert_eq!(
            extract_trycloudflare_url(line),
            Some("https://bright-forest-42.trycloudflare.com")
        );
        assert_eq!(
            extract_trycloudflare_url("Visit https://trycloudflare.com for docs"),
            None
        );
        assert!(is_tunnel_registered(
            "2026-12-02T10:00:01Z INF Registered tunnel connection connIndex=0"
        ));
    }

    #[test]
    fn managed_run_command_never_puts_token_in_argv() {
        let cmd = build_managed_run_command("super-secret-tunnel-token");
        let std_cmd = cmd.as_std();
        let args: Vec<_> = std_cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(!args.iter().any(|a| a.contains("super-secret")));
        let envs: Vec<_> = std_cmd
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().to_string(),
                    v?.to_string_lossy().to_string(),
                ))
            })
            .collect();
        assert!(envs.contains(&("TUNNEL_TOKEN".into(), "super-secret-tunnel-token".into())));
    }

    #[tokio::test]
    async fn provision_cleanup_and_gc_lifecycle_respects_opt_in_access() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen);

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

                let body = if method == "POST" && path.ends_with("/cfd_tunnel") {
                    r#"{"success":true,"errors":[],"result":{"id":"tmp-tid-1","name":"sima-tmp-deadbeef","token":"tok-ephemeral"}}"#
                } else if method == "PUT" && path.contains("/configurations") {
                    r#"{"success":true,"errors":[],"result":{"tunnel_id":"tmp-tid-1","config":{"ingress":[]}}}"#
                } else if method == "GET" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":[{"id":"dns-ephem-1","type":"CNAME","name":"demo.example.com","content":"tmp-tid-1.cfargotunnel.com","proxied":true}],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "PUT" && path.contains("/dns_records/") {
                    r#"{"success":true,"errors":[],"result":{"id":"dns-ephem-1","type":"CNAME","name":"demo.example.com","content":"tmp-tid-1.cfargotunnel.com","proxied":true}}"#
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

        let lease_dir = tempfile::tempdir().unwrap();
        let cf = CloudflareClient::with_base(format!("http://{addr}"), "tok", "acct-1").unwrap();

        let (lease, lease_path, token, warnings) = provision_ephemeral_resources(
            &cf,
            &EphemeralShareRequest {
                service: "http://localhost:3000".into(),
                is_http: true,
                hostname: Some("demo".into()),
                base_domain: "example.com".into(),
                zone_id: "zone-1".into(),
                profile_name: "prod".into(),
                access: false,
                policies: vec![],
                browser_terminal: false,
            },
            lease_dir.path(),
        )
        .await
        .unwrap();

        assert_eq!(token, "tok-ephemeral");
        assert_eq!(lease.hostname, "demo.example.com");
        assert!(lease.access_app_id.is_none());
        assert!(warnings.is_empty());
        assert!(lease_path.exists());

        // Simulate a crashed process by rewriting lease PID to an unused PID and running GC.
        let mut crashed = lease.clone();
        crashed.pid = 999_999;
        save_lease(lease_dir.path(), &crashed).unwrap();
        assert_eq!(count_stale_leases(lease_dir.path()), 1);

        let gc = gc_stale_leases(&cf, "prod", lease_dir.path())
            .await
            .unwrap();
        assert_eq!(gc.cleaned.len(), 1);
        assert!(gc.failures.is_empty());
        assert!(!lease_path.exists());

        let calls = seen.lock().unwrap();
        assert!(!calls.iter().any(|c| c.contains("/access/apps")));
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("DELETE ") && c.contains("/dns_records/"))
        );
        assert!(
            calls
                .iter()
                .any(|c| c.starts_with("DELETE ") && c.ends_with("/cfd_tunnel/tmp-tid-1"))
        );
    }

    #[tokio::test]
    async fn run_wrapped_command_injects_env_and_returns_exit_code() {
        let out = run_wrapped_command(
            &[
                "sh".into(),
                "-c".into(),
                "test \"$SIMA_PUBLIC_URL\" = \"https://demo.trycloudflare.com\"".into(),
            ],
            &[("SIMA_PUBLIC_URL", "https://demo.trycloudflare.com")],
            std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(out, WrapOutcome::ChildExited(0));

        let fail = run_wrapped_command(
            &["sh".into(), "-c".into(), "exit 7".into()],
            &[],
            std::future::pending(),
        )
        .await
        .unwrap();
        assert_eq!(fail, WrapOutcome::ChildExited(7));
    }

    #[tokio::test]
    async fn provision_and_cleanup_with_access_deletes_app_dns_and_tunnel_in_order() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen);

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

                let body = if method == "GET" && path.contains("/access/policies") {
                    r#"{"success":true,"errors":[],"result":[{"id":"pol-team","name":"allow-team","decision":"allow","include":[]}],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "POST" && path.ends_with("/cfd_tunnel") {
                    r#"{"success":true,"errors":[],"result":{"id":"tmp-tid-2","name":"sima-tmp-cafebabe","token":"tok-2"}}"#
                } else if method == "PUT" && path.contains("/configurations") {
                    r#"{"success":true,"errors":[],"result":{"tunnel_id":"tmp-tid-2","config":{"ingress":[]}}}"#
                } else if method == "GET" && path.contains("/dns_records") {
                    r#"{"success":true,"errors":[],"result":[{"id":"dns-2","type":"CNAME","name":"rescue.example.com","content":"tmp-tid-2.cfargotunnel.com","proxied":true}],"result_info":{"page":1,"total_pages":1}}"#
                } else if method == "PUT" && path.contains("/dns_records/") {
                    r#"{"success":true,"errors":[],"result":{"id":"dns-2","type":"CNAME","name":"rescue.example.com","content":"tmp-tid-2.cfargotunnel.com","proxied":true}}"#
                } else if method == "POST" && path.contains("/access/apps") {
                    r#"{"success":true,"errors":[],"result":{"id":"app-ephem-7","name":"sima-tmp-cafebabe","type":"self_hosted","domain":"rescue.example.com","destinations":[{"type":"public","uri":"rescue.example.com"}],"policies":[{"id":"pol-team"}]}}"#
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

        let lease_dir = tempfile::tempdir().unwrap();
        let cf = CloudflareClient::with_base(format!("http://{addr}"), "tok", "acct-1").unwrap();

        let (lease, lease_path, _token, _) = provision_ephemeral_resources(
            &cf,
            &EphemeralShareRequest {
                service: "ssh://localhost:22".into(),
                is_http: false,
                hostname: Some("rescue.example.com".into()),
                base_domain: "example.com".into(),
                zone_id: "zone-1".into(),
                profile_name: "prod".into(),
                access: true,
                policies: vec!["allow-team".into()],
                browser_terminal: false,
            },
            lease_dir.path(),
        )
        .await
        .unwrap();

        assert_eq!(lease.access_app_id.as_deref(), Some("app-ephem-7"));
        let errs = cleanup_lease(&cf, &lease, Some(&lease_path)).await;
        assert!(errs.is_empty());
        assert!(!lease_path.exists());

        let calls = seen.lock().unwrap();
        let del_app = calls
            .iter()
            .position(|c| c.starts_with("DELETE ") && c.contains("/access/apps/app-ephem-7"))
            .expect("should delete access app");
        let del_dns = calls
            .iter()
            .position(|c| c.starts_with("DELETE ") && c.contains("/dns_records/dns-2"))
            .expect("should delete DNS CNAME");
        let del_tun = calls
            .iter()
            .position(|c| c.starts_with("DELETE ") && c.ends_with("/cfd_tunnel/tmp-tid-2"))
            .expect("should delete tunnel");
        assert!(del_app < del_dns && del_dns < del_tun);
    }
}
