use std::path::PathBuf;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, SimaError>;

#[derive(Debug, Error)]
pub enum SimaError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("cloudflare API error (HTTP {status}): {message}")]
    CloudflareApi { status: u16, message: String },

    #[error("cloudflare access login required for {hostname}")]
    AccessLoginRequired { hostname: String },

    #[error(
        "cloudflare access policy denied for {hostname}: account may not be permitted by Access policy"
    )]
    AccessPolicyDenied { hostname: String },

    #[error(
        "cloudflared binary not found in PATH (install via `mise install` or Cloudflare packages)"
    )]
    CloudflaredMissing,

    #[error("tunnel error: {0}")]
    Tunnel(String),

    #[error("unknown SSH host key for {hostname} ({algorithm} {fingerprint})")]
    HostKeyUnknown {
        hostname: String,
        algorithm: String,
        fingerprint: String,
    },

    #[error(
        "SSH host key MISMATCH for {hostname} (possible MITM or host reinstall; known_hosts line {line})"
    )]
    HostKeyMismatch { hostname: String, line: usize },

    #[error(
        "SSH authentication required for {user}@{hostname} (provide password or encrypted key passphrase)"
    )]
    SshAuthRequired { hostname: String, user: String },

    #[error("ssh error: {0}")]
    Ssh(String),

    #[error("manifest error ({path:?}): {message}")]
    Manifest { path: PathBuf, message: String },

    #[error("not yet implemented: {0}")]
    Unimplemented(&'static str),

    #[error(transparent)]
    Http(#[from] reqwest::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Yaml(#[from] serde_yaml_ng::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}
