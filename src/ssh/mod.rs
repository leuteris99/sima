pub mod russh_client;

pub use russh_client::{
    ActiveForward, HostKeyPolicy, RusshConnectParams, RusshSession, default_ssh_username,
};

use crate::error::{Result, SimaError};
use crate::tunnel::ServiceTokenCredentials;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Handshake deadline on loopback forwarders (loopback TCP dial always succeeds).
pub const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshMode {
    /// Embedded async `russh` session (supports Ratatui PTY & live -L/-R toggles).
    Russh,
    /// Hand off directly to system OpenSSH (`ProxyCommand` or loopback with HostKeyAlias).
    RawOpenSsh,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRule {
    pub bind_port: u16,
    pub target_host: String,
    pub target_port: u16,
}

/// Parse `local_port:host:remote_port` forward specs.
pub fn parse_forward_rule(spec: &str) -> Result<ForwardRule> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(SimaError::Ssh(format!(
            "invalid forward rule '{spec}': expected local_port:host:remote_port"
        )));
    }
    let bind_port: u16 = parts[0]
        .parse()
        .map_err(|_| SimaError::Ssh(format!("invalid bind port in '{spec}'")))?;
    let target_host = parts[1].trim().to_string();
    if target_host.is_empty() {
        return Err(SimaError::Ssh(format!("empty target host in '{spec}'")));
    }
    let target_port: u16 = parts[2]
        .parse()
        .map_err(|_| SimaError::Ssh(format!("invalid target port in '{spec}'")))?;

    Ok(ForwardRule {
        bind_port,
        target_host,
        target_port,
    })
}

/// OpenSSH CLI options that pin `known_hosts` verification to the logical hostname
/// rather than the ephemeral loopback listener address.
pub fn pinned_openssh_args(logical_hostname: &str) -> Vec<String> {
    vec![
        "-o".into(),
        format!("HostKeyAlias={logical_hostname}"),
        "-o".into(),
        "CheckHostIP=no".into(),
        "-o".into(),
        "StrictHostKeyChecking=ask".into(),
    ]
}

/// Split optional `user@target` syntax into `(Some(user), target)` or `(None, target)`.
pub fn parse_user_and_target(input: &str) -> (Option<String>, String) {
    if let Some((u, host)) = input.split_once('@')
        && !u.is_empty()
        && !host.is_empty()
    {
        return (Some(u.to_string()), host.to_string());
    }
    (None, input.to_string())
}

/// Run system OpenSSH using zero-port stdio `ProxyCommand` (`cloudflared access ssh --hostname %h`).
/// Service tokens are passed exclusively via environment variables.
pub async fn run_openssh_proxy(
    hostname: &str,
    user: Option<&str>,
    local_forwards: &[ForwardRule],
    remote_forwards: &[ForwardRule],
    remote_cmd: &[String],
    service_token: Option<&ServiceTokenCredentials>,
) -> Result<i32> {
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-o",
        "ProxyCommand=cloudflared access ssh --hostname %h",
        "-o",
        "ConnectTimeout=30",
        "-o",
        "ServerAliveInterval=30",
    ]);

    for f in local_forwards {
        cmd.args([
            "-L",
            &format!("{}:{}:{}", f.bind_port, f.target_host, f.target_port),
        ]);
    }
    for f in remote_forwards {
        cmd.args([
            "-R",
            &format!("{}:{}:{}", f.bind_port, f.target_host, f.target_port),
        ]);
    }

    let destination = match user {
        Some(u) => format!("{u}@{hostname}"),
        None => hostname.to_string(),
    };
    cmd.arg(destination);
    if !remote_cmd.is_empty() {
        cmd.args(remote_cmd);
    }

    if let Some(tok) = service_token {
        cmd.env("TUNNEL_SERVICE_TOKEN_ID", &tok.client_id);
        cmd.env("TUNNEL_SERVICE_TOKEN_SECRET", &tok.client_secret);
    }

    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let status = cmd.status().await?;
    Ok(status.code().unwrap_or(1))
}

/// Render a managed `~/.ssh/config` block using zero-port stdio `ProxyCommand`.
pub fn render_ssh_config_entry(alias: &str, hostname: &str, user: Option<&str>) -> String {
    let mut out = format!(
        "Host {alias}\n  HostName {hostname}\n  ProxyCommand cloudflared access ssh --hostname %h\n"
    );
    if let Some(u) = user {
        out.push_str(&format!("  User {u}\n"));
    }
    out
}

/// Write a managed `~/.ssh/config.d/sima.conf` file with `0600` permissions.
pub fn write_ssh_config_file(contents: &str) -> Result<PathBuf> {
    let base = directories::BaseDirs::new()
        .ok_or_else(|| SimaError::Ssh("could not locate user home directory".into()))?;
    let dir = base.home_dir().join(".ssh").join("config.d");
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let path = dir.join("sima.conf");
    std::fs::write(&path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forward_rule() {
        let r = parse_forward_rule("15432:127.0.0.1:5432").unwrap();
        assert_eq!(r.bind_port, 15432);
        assert_eq!(r.target_host, "127.0.0.1");
        assert_eq!(r.target_port, 5432);
        assert!(parse_forward_rule("bad").is_err());
    }

    #[test]
    fn renders_proxy_command_ssh_config() {
        let block = render_ssh_config_entry("prod-eu", "prod-eu-ssh.example.com", Some("ops"));
        assert!(block.contains("ProxyCommand cloudflared access ssh --hostname %h"));
        assert!(block.contains("User ops"));
    }

    #[test]
    fn parses_user_and_target_prefix() {
        assert_eq!(
            parse_user_and_target("ops@prod-ssh"),
            (Some("ops".into()), "prod-ssh".into())
        );
        assert_eq!(parse_user_and_target("prod-ssh"), (None, "prod-ssh".into()));
        assert_eq!(
            parse_user_and_target("admin@ssh.example.com"),
            (Some("admin".into()), "ssh.example.com".into())
        );
        assert_eq!(parse_user_and_target("@bare"), (None, "@bare".into()));
    }
}
