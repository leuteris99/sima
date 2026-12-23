pub mod handlers;

use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::path::PathBuf;

/// sima — manage and connect to remote resources via Cloudflare Tunnels and Access.
///
/// Running `sima` without a subcommand launches the interactive Ratatui TUI.
#[derive(Debug, Parser)]
#[command(name = "sima", version, about, propagate_version = true)]
pub struct Cli {
    /// Active profile name (overrides config default & SIMA_PROFILE)
    #[arg(short, long, global = true, env = "SIMA_PROFILE")]
    pub profile: Option<String>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Refuse interactive prompts and browser flows (CI / agent / service mode)
    #[arg(long, global = true, env = "SIMA_NON_INTERACTIVE")]
    pub non_interactive: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Interactive setup wizard for Cloudflare profile, zone, and domain
    Init,

    /// Manage Cloudflare account profiles
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },

    /// Verify cloudflared, keyring, API token scopes, Access session, and tunnel health
    Doctor,

    /// Manage remotely-managed Cloudflare Tunnels (config_src: cloudflare)
    Tunnel {
        #[command(subcommand)]
        action: TunnelAction,
    },

    /// Manage published resources (ingress rule + DNS CNAME + optional Access)
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },

    /// Manage private network CIDR routes and Virtual Networks (WARP-to-Tunnel)
    Net {
        #[command(subcommand)]
        action: NetAction,
    },

    /// Manage Cloudflare Access auth, reusable policies, service tokens, and SSH CA
    Access {
        #[command(subcommand)]
        action: AccessAction,
    },

    /// Connect to a resource (SSH via russh or --raw OpenSSH, TCP forward, HTTP, RDP)
    Connect {
        /// Resource alias or hostname (optionally prefixed with `user@`, e.g. `ops@prod-ssh`)
        resource: String,

        /// Explicit SSH username (overrides `user@` prefix and manifest `ssh_user`)
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Hand off directly to system OpenSSH instead of embedded russh
        #[arg(long)]
        raw: bool,

        /// Local port forward(s) in local_port:host:remote_port format
        #[arg(short = 'L', long = "local-forward")]
        local_forwards: Vec<String>,

        /// Remote port forward(s) in remote_port:host:local_port format
        #[arg(short = 'R', long = "remote-forward")]
        remote_forwards: Vec<String>,
    },

    /// Open a local loopback forward to a TCP/SSH/RDP resource (optionally wrapping `-- <cmd>`)
    Forward {
        resource: String,

        /// Local loopback port (0 for ephemeral OS-assigned port)
        #[arg(short = 'P', long, default_value_t = 0)]
        port: u16,

        /// Copy `127.0.0.1:<port>` to the clipboard once ready
        #[arg(long)]
        copy: bool,

        /// Optional command to run while the forward is active (receives SIMA_LOCAL_PORT & SIMA_LOCAL_ADDR)
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Open a temporary Cloudflare Tunnel (Quick trycloudflare.com or ephemeral Managed) until exit or `-- <cmd>` finishes
    Share {
        /// Local target to expose (`3000`, `127.0.0.1:8080`, `http://localhost:3000`, `ssh://localhost:22`, `tcp://10.0.0.5:5432`)
        #[arg(required_unless_present = "gc")]
        target: Option<String>,

        /// Custom hostname or subdomain on your Cloudflare zone (switches to Ephemeral Managed Tunnel)
        #[arg(long)]
        hostname: Option<String>,

        /// Force Ephemeral Managed Tunnel on your Cloudflare account/base_domain (auto-cleaned on exit)
        #[arg(long)]
        managed: bool,

        /// Force zero-auth Quick Tunnel (`*.trycloudflare.com`; HTTP/HTTPS only)
        #[arg(long)]
        quick: bool,

        /// Opt-in: protect the ephemeral tunnel with a Cloudflare Access application (switches to Managed)
        #[arg(long)]
        access: bool,

        /// Reusable Access policy name(s) or ID(s) to attach (requires --access)
        #[arg(long = "policy", requires = "access")]
        policies: Vec<String>,

        /// Enable browser-rendered terminal on the ephemeral Access app (requires --access)
        #[arg(long, requires = "access")]
        browser_terminal: bool,

        /// Copy the public URL to the clipboard once ready
        #[arg(long)]
        copy: bool,

        /// Clean up orphaned ephemeral managed tunnels left behind by crashed runs
        #[arg(long)]
        gc: bool,

        /// Optional command to run while the tunnel is open (receives SIMA_PUBLIC_URL & SIMA_PUBLIC_HOST)
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Run a remote command over SSH or authenticated HTTP curl wrapper
    Exec {
        /// Resource alias or hostname (optionally `user@resource`)
        resource: String,

        /// Explicit SSH username
        #[arg(short = 'u', long)]
        user: Option<String>,

        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Generate ~/.ssh/config ProxyCommand entries for SSH resources
    SshConfig {
        /// Write to ~/.ssh/config.d/sima.conf instead of printing to stdout
        #[arg(long)]
        write: bool,
    },

    /// Export live Cloudflare state to a declarative sima.yaml manifest
    Export {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Show drift between sima.yaml and live Cloudflare state
    Diff {
        #[arg(short = 'f', long, default_value = "sima.yaml")]
        file: PathBuf,

        /// Also flag live resources/routes not declared in sima.yaml for deletion
        #[arg(long)]
        prune: bool,
    },

    /// Reconcile live Cloudflare state to match sima.yaml
    Apply {
        #[arg(short = 'f', long, default_value = "sima.yaml")]
        file: PathBuf,

        /// Print planned API operations without mutating Cloudflare
        #[arg(long)]
        dry_run: bool,

        /// Delete live resources/routes on managed tunnels that are absent from sima.yaml
        #[arg(long)]
        prune: bool,
    },

    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish)
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    List,
    Use {
        name: String,
    },
    Add {
        name: String,
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        zone_id: String,
        #[arg(long)]
        base_domain: String,
        #[arg(long)]
        team_domain: Option<String>,
    },
    Remove {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TunnelAction {
    Create {
        name: String,
    },
    List,
    Info {
        name: String,
    },
    Token {
        name: String,
    },
    Bootstrap {
        name: String,
        #[arg(long, value_enum, default_value_t = BootstrapFormat::Systemd)]
        format: BootstrapFormat,
        /// Push the 0600 env file and start cloudflared directly on a remote host via SSH (e.g. `ubuntu@10.0.0.5`)
        #[arg(long = "ssh")]
        ssh_target: Option<String>,
    },
    Delete {
        name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum BootstrapFormat {
    Systemd,
    Docker,
    Compose,
    Sh,
}

#[derive(Debug, Subcommand)]
pub enum ResourceAction {
    /// Publish a resource (does NOT add Cloudflare Access unless --access is passed)
    Add {
        name: String,

        /// Tunnel name or UUID
        #[arg(long)]
        tunnel: String,

        /// Origin service URL (e.g. ssh://localhost:22, tcp://10.0.0.5:5432, http://localhost:8080)
        #[arg(long)]
        service: String,

        /// Public hostname (defaults to <name>.<base_domain>)
        #[arg(long)]
        hostname: Option<String>,

        /// Opt-in: create a Cloudflare Access self-hosted application on top of this resource
        #[arg(long)]
        access: bool,

        /// Reusable Access policy name(s) or ID(s) to attach (requires --access)
        #[arg(long = "policy", requires = "access")]
        policies: Vec<String>,

        /// Enable browser-rendered terminal (SSH/VNC/RDP only; requires --access)
        #[arg(long, requires = "access")]
        browser_terminal: bool,

        /// Default SSH username saved to sima.yaml (with --save)
        #[arg(long)]
        ssh_user: Option<String>,

        /// Also record the new resource in local sima.yaml
        #[arg(long)]
        save: bool,
    },
    List {
        #[arg(long)]
        tunnel: Option<String>,
    },
    Info {
        name: String,
    },
    /// Attach Cloudflare Access protection to an existing public resource
    Protect {
        name: String,
        #[arg(long = "policy", required = true)]
        policies: Vec<String>,
        #[arg(long)]
        browser_terminal: bool,
    },
    /// Remove Cloudflare Access protection from a resource
    Unprotect {
        name: String,
    },
    Remove {
        name: String,
        #[arg(long)]
        keep_dns: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetAction {
    Route {
        #[command(subcommand)]
        action: RouteAction,
    },
    Vnet {
        #[command(subcommand)]
        action: VnetAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum RouteAction {
    Add {
        cidr: String,
        #[arg(long)]
        tunnel: String,
        #[arg(long)]
        vnet: Option<String>,
        #[arg(long)]
        comment: Option<String>,
    },
    List,
    Remove {
        cidr: String,
        #[arg(long)]
        vnet: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum VnetAction {
    List,
    Create {
        name: String,
        #[arg(long)]
        comment: Option<String>,
    },
    Delete {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AccessAction {
    Login {
        resource: Option<String>,
    },
    Status,
    Logout {
        #[arg(long)]
        all: bool,
    },
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    Token {
        #[command(subcommand)]
        action: ServiceTokenAction,
    },
    SshCa {
        #[command(subcommand)]
        action: SshCaAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    List,
    Create {
        name: String,
        /// `allow`, `non_identity` (Service Auth), `block`, or `bypass`
        #[arg(long, default_value = "allow")]
        decision: String,
        /// Include email address(es)
        #[arg(long = "email")]
        emails: Vec<String>,
        /// Include email domain(s), e.g. example.com
        #[arg(long = "email-domain")]
        email_domains: Vec<String>,
        /// Include service token ID(s) (for `non_identity` policies)
        #[arg(long = "service-token")]
        service_tokens: Vec<String>,
    },
    Delete {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceTokenAction {
    List,
    Create {
        name: String,
        #[arg(long, default_value = "8760h")]
        duration: String,
    },
    Refresh {
        name: String,
    },
    Delete {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SshCaAction {
    List,
    Generate,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn generates_shell_completions_for_bash_zsh_fish() {
        Cli::command().debug_assert();
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut cmd = Cli::command();
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut cmd, "sima", &mut buf);
            let out = String::from_utf8(buf).unwrap();
            assert!(
                out.contains("sima"),
                "completion for {shell:?} should reference sima"
            );
            assert!(
                out.contains("completions"),
                "completion for {shell:?} should include subcommand"
            );
        }
    }

    #[test]
    fn parses_share_and_forward_wrapped_commands() {
        let cli = Cli::try_parse_from(["sima", "share", "3000", "--", "npm", "run", "dev"])
            .expect("should parse share with wrapped command");
        match cli.command {
            Some(Command::Share {
                target,
                command,
                gc,
                ..
            }) => {
                assert_eq!(target.as_deref(), Some("3000"));
                assert!(!gc);
                assert_eq!(command, vec!["npm", "run", "dev"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let gc_cli = Cli::try_parse_from(["sima", "share", "--gc"]).expect("should parse --gc");
        assert!(matches!(
            gc_cli.command,
            Some(Command::Share {
                target: None,
                gc: true,
                ..
            })
        ));

        let fwd_cli = Cli::try_parse_from([
            "sima",
            "forward",
            "prod-db",
            "--",
            "psql",
            "-h",
            "127.0.0.1",
        ])
        .expect("should parse forward with wrapped command");
        match fwd_cli.command {
            Some(Command::Forward {
                resource, command, ..
            }) => {
                assert_eq!(resource, "prod-db");
                assert_eq!(command, vec!["psql", "-h", "127.0.0.1"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
