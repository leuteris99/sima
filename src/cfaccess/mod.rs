use crate::error::{Result, SimaError};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// Safety skew before expiry.
pub const EXPIRY_SKEW_SECS: i64 = 60;
/// Maximum wait for interactive browser Access login.
pub const DEFAULT_LOGIN_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessState {
    AppToken { expires_at: DateTime<Utc> },
    OrgToken { expires_at: DateTime<Utc> },
    LoginRequired,
}

impl AccessState {
    pub fn login_required(&self) -> bool {
        matches!(self, Self::LoginRequired)
    }
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    exp: Option<i64>,
}

/// Default `cloudflared` token cache directory (`~/.cloudflared`).
pub fn default_store_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|d| d.home_dir().join(".cloudflared"))
}

/// Inspect cached `~/.cloudflared` tokens without side effects or network calls.
pub fn check_cached_tokens(store_dir: &Path, hostname: &str, now: DateTime<Utc>) -> AccessState {
    let entries = match std::fs::read_dir(store_dir) {
        Ok(e) => e,
        Err(_) => return AccessState::LoginRequired,
    };

    let host_prefix = format!("{}-", hostname.to_ascii_lowercase());
    let mut best_org: Option<DateTime<Utc>> = None;

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.ends_with("-token") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Some(exp) = parse_jwt_expiry(raw.trim()) else {
            continue;
        };
        if exp.timestamp() <= now.timestamp() + EXPIRY_SKEW_SECS {
            continue;
        }

        if !hostname.is_empty() && name.starts_with(&host_prefix) && !name.ends_with("-org-token") {
            return AccessState::AppToken { expires_at: exp };
        }
        if name.ends_with("-org-token") && best_org.is_none_or(|cur| exp > cur) {
            best_org = Some(exp);
        }
    }

    match best_org {
        Some(expires_at) => AccessState::OrgToken { expires_at },
        None => AccessState::LoginRequired,
    }
}

/// Remove cached Access tokens from `~/.cloudflared`.
pub fn clear_cached_tokens(store_dir: &Path, hostname: Option<&str>) -> Result<usize> {
    let entries = match std::fs::read_dir(store_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(SimaError::Io(e)),
    };

    let prefix = hostname.map(|h| format!("{}-", h.to_ascii_lowercase()));
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.ends_with("-token") {
            continue;
        }
        let matches = match &prefix {
            Some(p) => name.starts_with(p),
            None => true,
        };
        if matches && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Run `cloudflared access login --quiet https://<hostname>`, surfacing the browser login URL
/// once via `on_url` and enforcing `DEFAULT_LOGIN_TIMEOUT`.
pub async fn login<F>(hostname: &str, non_interactive: bool, mut on_url: F) -> Result<()>
where
    F: FnMut(&str),
{
    if non_interactive {
        return Err(SimaError::AccessLoginRequired {
            hostname: hostname.to_string(),
        });
    }

    let url_arg = if hostname.starts_with("http://") || hostname.starts_with("https://") {
        hostname.to_string()
    } else {
        format!("https://{hostname}")
    };

    let mut child = Command::new("cloudflared")
        .args(["access", "login", "--quiet", &url_arg])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SimaError::CloudflaredMissing
            } else {
                SimaError::Io(e)
            }
        })?;

    let stderr = child.stderr.take();
    let stdout = child.stdout.take();
    let mut url_reported = false;

    let work = async {
        let mut lines_out = stdout.map(|s| BufReader::new(s).lines());
        let mut lines_err = stderr.map(|s| BufReader::new(s).lines());
        let mut tail = Vec::<String>::new();

        loop {
            tokio::select! {
                res = async {
                    match lines_err.as_mut() {
                        Some(r) => r.next_line().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(Some(line)) => {
                            if !url_reported && let Some(u) = extract_login_url(&line) {
                                url_reported = true;
                                on_url(u);
                            }
                            push_tail(&mut tail, line);
                        }
                        Ok(None) => lines_err = None,
                        Err(_) => lines_err = None,
                    }
                }
                res = async {
                    match lines_out.as_mut() {
                        Some(r) => r.next_line().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(Some(line)) => {
                            if !url_reported && let Some(u) = extract_login_url(&line) {
                                url_reported = true;
                                on_url(u);
                            }
                            push_tail(&mut tail, line);
                        }
                        Ok(None) => lines_out = None,
                        Err(_) => lines_out = None,
                    }
                }
                status = child.wait() => {
                    let st = status?;
                    if st.success() {
                        return Ok(());
                    }
                    return Err(SimaError::Tunnel(format!(
                        "cloudflared access login failed ({st}): {}",
                        tail.join(" | ")
                    )));
                }
            }
        }
    };

    match tokio::time::timeout(DEFAULT_LOGIN_TIMEOUT, work).await {
        Ok(res) => res,
        Err(_) => {
            let _ = child.kill().await;
            Err(SimaError::Tunnel(format!(
                "cloudflared access login timed out after {}s",
                DEFAULT_LOGIN_TIMEOUT.as_secs()
            )))
        }
    }
}

fn push_tail(tail: &mut Vec<String>, line: String) {
    if tail.len() >= 10 {
        tail.remove(0);
    }
    tail.push(line);
}

/// Open a URL in the user's default browser (cross-platform).
pub fn open_browser(url: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(())
}

/// Decode the JWT payload's `exp` claim locally without verifying the signature.
pub fn parse_jwt_expiry(token: &str) -> Option<DateTime<Utc>> {
    let payload_b64 = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: JwtClaims = serde_json::from_slice(&bytes).ok()?;
    DateTime::from_timestamp(claims.exp?, 0)
}

/// Detect whether a `cloudflared` output line is prompting for browser Access login.
pub fn is_login_prompt(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("browser window should have opened")
        || lower.contains("please open the following url")
        || lower.contains("if the browser failed to open")
}

/// Extract a `/cdn-cgi/access/...` login URL from `cloudflared` output.
pub fn extract_login_url(line: &str) -> Option<&str> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    if candidate.contains("/cdn-cgi/access/") {
        Some(candidate)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_jwt(exp: i64) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"exp":{exp}}}"#));
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn scans_and_clears_cached_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let now = DateTime::from_timestamp(1_700_000_000, 0).unwrap();

        std::fs::write(
            dir.path().join("ssh.example.com-aud1-token"),
            fake_jwt(now.timestamp() + 30),
        )
        .unwrap();
        assert_eq!(
            check_cached_tokens(dir.path(), "ssh.example.com", now),
            AccessState::LoginRequired
        );

        std::fs::write(
            dir.path().join("team-org-token"),
            fake_jwt(now.timestamp() + 3600),
        )
        .unwrap();
        assert!(matches!(
            check_cached_tokens(dir.path(), "ssh.example.com", now),
            AccessState::OrgToken { .. }
        ));

        let removed = clear_cached_tokens(dir.path(), None).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(
            check_cached_tokens(dir.path(), "ssh.example.com", now),
            AccessState::LoginRequired
        );
    }

    #[test]
    fn extracts_cloudflare_access_url() {
        let line = "Please open https://ssh.example.com/cdn-cgi/access/cli?foo=bar in browser";
        assert_eq!(
            extract_login_url(line),
            Some("https://ssh.example.com/cdn-cgi/access/cli?foo=bar")
        );
    }
}
