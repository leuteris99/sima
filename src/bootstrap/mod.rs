use crate::cli::BootstrapFormat;
use crate::error::{Result, SimaError};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Generate a remote `cloudflared` bootstrap snippet for a remotely-managed tunnel.
/// Never passes the raw tunnel token directly in argv when an env file can hide it from `ps`.
pub fn render_snippet(tunnel_name: &str, format: BootstrapFormat) -> String {
    match format {
        BootstrapFormat::Systemd => format!(
            r#"# Install cloudflared and store TUNNEL_TOKEN in a 0600 env file (hidden from ps)
sudo install -d -m 700 /etc/cloudflared
sudo install -m 600 /dev/null /etc/cloudflared/sima-{tunnel_name}.env
printf 'TUNNEL_TOKEN=%s\n' "$SIMA_TUNNEL_TOKEN" | sudo tee /etc/cloudflared/sima-{tunnel_name}.env >/dev/null
sudo systemctl enable --now cloudflared@sima-{tunnel_name}"#
        ),
        BootstrapFormat::Docker => format!(
            r#"docker run -d --name sima-{tunnel_name} --restart unless-stopped \
  --env-file ./{tunnel_name}.env \
  cloudflare/cloudflared:latest tunnel --no-autoupdate run"#
        ),
        BootstrapFormat::Compose => format!(
            r#"services:
  cloudflared-{tunnel_name}:
    image: cloudflare/cloudflared:latest
    restart: unless-stopped
    command: tunnel --no-autoupdate run
    environment:
      - TUNNEL_TOKEN=${{SIMA_TUNNEL_TOKEN}}"#
        ),
        BootstrapFormat::Sh => r#"export TUNNEL_TOKEN="$SIMA_TUNNEL_TOKEN"
cloudflared tunnel --no-autoupdate run"#
            .to_string(),
    }
}

/// Build the remote bootstrap script that reads `TUNNEL_TOKEN` from stdin (never argv!).
pub fn build_remote_ssh_script(tunnel_name: &str, format: BootstrapFormat) -> String {
    let safe_name: String = tunnel_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    match format {
        BootstrapFormat::Systemd | BootstrapFormat::Sh => format!(
            r#"set -euo pipefail
TOKEN="$(cat)"
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "cloudflared not found; please install cloudflared from https://pkg.cloudflare.com" >&2
  exit 1
fi
sudo install -d -m 700 /etc/cloudflared
printf 'TUNNEL_TOKEN=%s\n' "$TOKEN" | sudo tee /etc/cloudflared/sima-{safe_name}.env >/dev/null
sudo chmod 600 /etc/cloudflared/sima-{safe_name}.env
sudo tee /etc/systemd/system/sima-cloudflared-{safe_name}.service >/dev/null <<'UNIT'
[Unit]
Description=Cloudflare Tunnel ({safe_name}) managed by sima
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
EnvironmentFile=/etc/cloudflared/sima-{safe_name}.env
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now sima-cloudflared-{safe_name}.service
echo "Started sima-cloudflared-{safe_name}.service""#
        ),
        BootstrapFormat::Docker | BootstrapFormat::Compose => format!(
            r#"set -euo pipefail
TOKEN="$(cat)"
if ! command -v docker >/dev/null 2>&1; then
  echo "docker not found on remote host" >&2
  exit 1
fi
install -m 600 /dev/null "./sima-{safe_name}.env"
printf 'TUNNEL_TOKEN=%s\n' "$TOKEN" > "./sima-{safe_name}.env"
docker rm -f "sima-{safe_name}" >/dev/null 2>&1 || true
docker run -d --name "sima-{safe_name}" --restart unless-stopped \
  --env-file "./sima-{safe_name}.env" \
  cloudflare/cloudflared:latest tunnel --no-autoupdate run
echo "Started container sima-{safe_name}""#
        ),
    }
}

/// Push tunnel credentials over SSH stdin (never argv) and start `cloudflared` on `ssh_target`.
pub async fn push_over_ssh(
    ssh_target: &str,
    tunnel_name: &str,
    tunnel_token: &str,
    format: BootstrapFormat,
) -> Result<()> {
    let script = build_remote_ssh_script(tunnel_name, format);
    let mut ssh_cmd = Command::new("ssh")
        .args([ssh_target, "bash", "-c", &script])
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()?;

    if let Some(mut stdin) = ssh_cmd.stdin.take() {
        stdin.write_all(tunnel_token.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let status = ssh_cmd.wait().await?;
    if !status.success() {
        return Err(SimaError::Tunnel(format!(
            "remote bootstrap on '{ssh_target}' exited with {status}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_snippet_uses_0600_env_file() {
        let out = render_snippet("prod-eu-1", BootstrapFormat::Systemd);
        assert!(out.contains("install -m 600"));
        assert!(out.contains("sima-prod-eu-1.env"));
    }

    #[test]
    fn remote_script_reads_token_from_stdin_and_sets_0600() {
        let script = build_remote_ssh_script("prod-eu-1", BootstrapFormat::Systemd);
        assert!(script.contains("TOKEN=\"$(cat)\""));
        assert!(script.contains("chmod 600"));
        assert!(script.contains("EnvironmentFile=/etc/cloudflared/sima-prod-eu-1.env"));
    }
}
