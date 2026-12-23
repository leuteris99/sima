use crate::cfaccess;
use crate::error::{Result, SimaError};
use std::net::TcpListener as StdTcpListener;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

pub const READINESS_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
pub struct ServiceTokenCredentials {
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardProtocol {
    Ssh,
    Tcp,
    Rdp,
}

/// Running local `cloudflared access <ssh|tcp|rdp>` loopback forwarder.
pub struct Forwarder {
    child: Child,
    pub local_port: u16,
    pub hostname: String,
}

impl Forwarder {
    /// Allocate an ephemeral OS-assigned port (if `requested_port == 0`), launch
    /// `cloudflared access <proto>`, and probe `127.0.0.1:<port>` for TCP readiness.
    pub async fn start(
        proto: ForwardProtocol,
        hostname: &str,
        requested_port: u16,
        service_token: Option<&ServiceTokenCredentials>,
        check_access: bool,
    ) -> Result<Self> {
        if check_access
            && service_token.is_none()
            && let Some(dir) = cfaccess::default_store_dir()
            && cfaccess::check_cached_tokens(&dir, hostname, chrono::Utc::now()).login_required()
        {
            return Err(SimaError::AccessLoginRequired {
                hostname: hostname.to_string(),
            });
        }

        let local_port = if requested_port == 0 {
            pick_ephemeral_port()?
        } else {
            requested_port
        };

        let mut cmd = build_forward_command(proto, hostname, local_port, service_token);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SimaError::CloudflaredMissing
            } else {
                SimaError::Io(e)
            }
        })?;

        let saw_login = Arc::new(Mutex::new(false));
        let tail = Arc::new(Mutex::new(Vec::<String>::new()));

        if let Some(stderr) = child.stderr.take() {
            let login_flag = Arc::clone(&saw_login);
            let tail_buf = Arc::clone(&tail);
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if cfaccess::is_login_prompt(&line) {
                        *login_flag.lock().unwrap() = true;
                    }
                    let mut t = tail_buf.lock().unwrap();
                    if t.len() >= 12 {
                        t.remove(0);
                    }
                    t.push(line);
                }
            });
        }

        let deadline = Instant::now() + READINESS_TIMEOUT;
        let addr = format!("127.0.0.1:{local_port}");
        loop {
            if *saw_login.lock().unwrap() {
                let _ = child.kill().await;
                return Err(SimaError::AccessLoginRequired {
                    hostname: hostname.to_string(),
                });
            }
            if let Ok(Some(status)) = child.try_wait() {
                let log = tail.lock().unwrap().join(" | ");
                return Err(SimaError::Tunnel(format!(
                    "cloudflared exited early ({status}): {log}"
                )));
            }
            if TcpStream::connect(&addr).await.is_ok() {
                return Ok(Self {
                    child,
                    local_port,
                    hostname: hostname.to_string(),
                });
            }
            if Instant::now() >= deadline {
                let _ = child.kill().await;
                let log = tail.lock().unwrap().join(" | ");
                return Err(SimaError::Tunnel(format!(
                    "timed out waiting for forwarder on {addr}: {log}"
                )));
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub async fn wait(&mut self) -> Result<std::process::ExitStatus> {
        Ok(self.child.wait().await?)
    }

    pub async fn close(mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for Forwarder {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn pick_ephemeral_port() -> Result<u16> {
    let listener = StdTcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Verify that `cloudflared` is available on PATH and return its version string.
pub async fn check_cloudflared_version() -> Result<String> {
    let output = Command::new("cloudflared")
        .arg("--version")
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SimaError::CloudflaredMissing
            } else {
                SimaError::Io(e)
            }
        })?;

    if !output.status.success() {
        return Err(SimaError::Tunnel(format!(
            "cloudflared --version exited with {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Retrieve an application JWT via `cloudflared access token -app=https://<hostname>`.
pub async fn fetch_access_token(hostname: &str) -> Result<String> {
    let url = if hostname.starts_with("http://") || hostname.starts_with("https://") {
        hostname.to_string()
    } else {
        format!("https://{hostname}")
    };
    let output = Command::new("cloudflared")
        .args(["access", "token", &format!("-app={url}")])
        .output()
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SimaError::CloudflaredMissing
            } else {
                SimaError::Io(e)
            }
        })?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(SimaError::Tunnel(format!(
            "cloudflared access token failed: {err}"
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Build a `cloudflared access <proto>` local loopback forwarder command.
/// Service tokens are injected **only via environment variables**, never argv.
pub fn build_forward_command(
    proto: ForwardProtocol,
    hostname: &str,
    local_port: u16,
    service_token: Option<&ServiceTokenCredentials>,
) -> Command {
    let sub = match proto {
        ForwardProtocol::Ssh => "ssh",
        ForwardProtocol::Tcp => "tcp",
        ForwardProtocol::Rdp => "rdp",
    };
    let url = match proto {
        ForwardProtocol::Ssh => format!("ssh://127.0.0.1:{local_port}"),
        ForwardProtocol::Tcp => format!("127.0.0.1:{local_port}"),
        ForwardProtocol::Rdp => format!("rdp://127.0.0.1:{local_port}"),
    };

    let mut cmd = Command::new("cloudflared");
    cmd.args(["access", sub, "--hostname", hostname, "--url", &url]);

    if let Some(tok) = service_token {
        cmd.env("TUNNEL_SERVICE_TOKEN_ID", &tok.client_id);
        cmd.env("TUNNEL_SERVICE_TOKEN_SECRET", &tok.client_secret);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_token_never_appears_in_argv() {
        let tok = ServiceTokenCredentials {
            client_id: "id-123".into(),
            client_secret: "secret-xyz".into(),
        };
        let cmd = build_forward_command(ForwardProtocol::Tcp, "db.example.com", 15432, Some(&tok));
        let args: Vec<_> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!args.iter().any(|a| a.contains("secret-xyz")));
        assert!(args.contains(&"127.0.0.1:15432".to_string()));
    }
}
