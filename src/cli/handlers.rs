use crate::bootstrap;
use crate::cfaccess;
use crate::cli::{
    AccessAction, Cli, Command, NetAction, PolicyAction, ProfileAction, ResourceAction,
    RouteAction, ServiceTokenAction, SshCaAction, TunnelAction, VnetAction,
};
use crate::clipboard;
use crate::cloudflare::{CloudflareClient, derive_tunnel_status};
use crate::config::{AppConfig, AuthMode, ProfileConfig, ResolvedProfile};
use crate::error::{Result, SimaError};
use crate::manifest::{Manifest, Protocol};
use crate::ops::{
    self, AddResourceRequest, DiscoveredResource, apply_manifest, compute_diff,
    discover_live_state, export_manifest, lookup_manifest_ssh_user, protect_resource,
    remove_resource, save_resource_to_manifest, unprotect_resource,
};
use crate::secrets::{self, KeyringStatus, SecretKind};
use crate::share::{
    self, EphemeralShareRequest, EphemeralTunnel, QuickTunnel, ShareMode, WrapOutcome,
};
use crate::ssh::{self, HostKeyPolicy, RusshConnectParams, RusshSession};
use crate::tunnel::{self, ForwardProtocol, Forwarder, ServiceTokenCredentials};
use clap::CommandFactory;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use serde::Serialize;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Serialize)]
struct DoctorReport {
    profile: String,
    base_domain: String,
    account_id_set: bool,
    zone_id_set: bool,
    keyring: String,
    api_token_source: String,
    api_token_status: String,
    cloudflared: String,
    access_cache: String,
    stale_leases: usize,
}

pub async fn dispatch(cli: Cli) -> Result<()> {
    let cfg_path = AppConfig::default_path()?;
    let mut cfg = AppConfig::load(&cfg_path)?;
    let profile = cfg.resolve_profile(cli.profile.as_deref());

    match cli.command {
        None => {
            if cli.non_interactive {
                return Err(SimaError::Config(
                    "TUI cannot start in --non-interactive mode; pass a subcommand".into(),
                ));
            }
            crate::tui::run(profile).await
        }
        Some(Command::Init) => run_init(&mut cfg, &cfg_path, cli.non_interactive),
        Some(Command::Profile { action }) => run_profile(&mut cfg, &cfg_path, action, cli.json),
        Some(Command::Doctor) => run_doctor(&profile, cli.json).await,
        Some(Command::Tunnel { action }) => run_tunnel(&profile, action, cli.json).await,
        Some(Command::Resource { action }) => run_resource(&profile, action, cli.json).await,
        Some(Command::Net { action }) => run_net(&profile, action, cli.json).await,
        Some(Command::Access { action }) => {
            run_access(&profile, action, cli.json, cli.non_interactive).await
        }
        Some(Command::Connect {
            resource,
            user,
            raw,
            local_forwards,
            remote_forwards,
        }) => {
            run_connect(
                &profile,
                &resource,
                user.as_deref(),
                raw,
                &local_forwards,
                &remote_forwards,
                cli.non_interactive,
            )
            .await
        }
        Some(Command::Forward {
            resource,
            port,
            copy,
            command,
        }) => {
            run_forward(
                &profile,
                &resource,
                port,
                copy,
                &command,
                cli.non_interactive,
            )
            .await
        }
        Some(Command::Share {
            target,
            hostname,
            managed,
            quick,
            access,
            policies,
            browser_terminal,
            copy,
            gc,
            command,
        }) => {
            run_share(
                &profile,
                ShareCliArgs {
                    target: target.as_deref(),
                    hostname: hostname.as_deref(),
                    managed,
                    quick,
                    access,
                    policies: &policies,
                    browser_terminal,
                    copy,
                    gc,
                    command: &command,
                    as_json: cli.json,
                },
            )
            .await
        }
        Some(Command::Exec {
            resource,
            user,
            command,
        }) => {
            run_exec(
                &profile,
                &resource,
                user.as_deref(),
                &command,
                cli.non_interactive,
            )
            .await
        }
        Some(Command::SshConfig { write }) => run_ssh_config(&profile, write).await,
        Some(Command::Export { output }) => run_export(&profile, output.as_deref()).await,
        Some(Command::Diff { file, prune }) => run_diff(&profile, &file, prune, cli.json).await,
        Some(Command::Apply {
            file,
            dry_run,
            prune,
        }) => run_apply(&profile, &file, dry_run, prune, cli.json).await,
        Some(Command::Completions { shell }) => {
            let mut cmd = Cli::command();
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut cmd, "sima", &mut buf);
            if let Err(e) = io::stdout().write_all(&buf)
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(SimaError::Io(e));
            }
            Ok(())
        }
    }
}

pub fn build_cf_client(profile: &ResolvedProfile) -> Result<CloudflareClient> {
    let token = profile.config.api_token.as_deref().ok_or_else(|| {
        SimaError::Config(
            "Cloudflare API token is not configured (set SIMA_CF_API_TOKEN or run `sima init`)"
                .into(),
        )
    })?;
    if profile.config.account_id.is_empty() {
        return Err(SimaError::Config(
            "Cloudflare account_id is not configured (set SIMA_CF_ACCOUNT_ID or run `sima init`)"
                .into(),
        ));
    }
    CloudflareClient::new(token, &profile.config.account_id)
}

pub fn service_token_from_profile(profile: &ResolvedProfile) -> Option<ServiceTokenCredentials> {
    if profile.config.auth_mode != AuthMode::Service {
        return None;
    }
    Some(ServiceTokenCredentials {
        client_id: profile.config.cf_service_token_id.clone()?,
        client_secret: profile.config.cf_service_token_secret.clone()?,
    })
}

fn prompt_line(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default}]: ");
    }
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn prompt_secret(label: &str) -> Result<String> {
    eprint!("{label}: ");
    io::stderr().flush()?;
    enable_raw_mode()?;
    let mut secret = String::new();
    let res = loop {
        match event::read()? {
            Event::Key(k) if k.kind == KeyEventKind::Press => match k.code {
                KeyCode::Enter => break Ok(secret),
                KeyCode::Esc => break Err(SimaError::Ssh("authentication cancelled".into())),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(SimaError::Ssh("authentication cancelled".into()));
                }
                KeyCode::Backspace => {
                    secret.pop();
                }
                KeyCode::Char(c) => secret.push(c),
                _ => {}
            },
            _ => {}
        }
    };
    let _ = disable_raw_mode();
    eprintln!();
    res
}

fn run_init(cfg: &mut AppConfig, cfg_path: &Path, non_interactive: bool) -> Result<()> {
    if non_interactive {
        return Err(SimaError::Config(
            "`sima init` requires an interactive terminal (use `sima profile add` in CI)".into(),
        ));
    }
    println!("Configure a sima Cloudflare profile (saved with 0600 permissions):");
    let name = prompt_line("Profile name", &cfg.active_profile)?;
    let existing = cfg.profiles.get(&name).cloned().unwrap_or_default();
    let account_id = prompt_line("Cloudflare Account ID", &existing.account_id)?;
    let zone_id = prompt_line("Cloudflare Zone ID", &existing.zone_id)?;
    let base_domain = prompt_line("Base domain (e.g. example.com)", &existing.base_domain)?;
    let team_domain = prompt_line(
        "Zero Trust team domain (optional)",
        existing.team_domain.as_deref().unwrap_or(""),
    )?;
    let api_token = prompt_line(
        "Cloudflare API Token (stored in OS keyring if available; blank to use SIMA_CF_API_TOKEN)",
        "",
    )?;

    let mut file_api_token = existing.api_token.clone();
    if !api_token.is_empty() {
        match secrets::set_secret(&name, SecretKind::CfApiToken, &api_token) {
            Ok(()) => {
                file_api_token = None;
                println!("Stored API token securely in OS keyring (service='sima').");
            }
            Err(e) => {
                eprintln!(
                    "warning: OS keyring unavailable ({e}); storing API token in 0600 config.yaml"
                );
                file_api_token = Some(api_token);
            }
        }
    }

    cfg.active_profile = name.clone();
    cfg.profiles.insert(
        name.clone(),
        ProfileConfig {
            account_id,
            zone_id,
            base_domain,
            team_domain: (!team_domain.is_empty()).then_some(team_domain),
            api_token: file_api_token,
            ..existing
        },
    );
    cfg.save(cfg_path)?;
    println!("Saved profile '{name}' to {}", cfg_path.display());
    Ok(())
}

fn run_profile(
    cfg: &mut AppConfig,
    cfg_path: &Path,
    action: ProfileAction,
    as_json: bool,
) -> Result<()> {
    match action {
        ProfileAction::List => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else if cfg.profiles.is_empty() {
                println!("No profiles configured. Run `sima init` or `sima profile add`.");
            } else {
                for (name, p) in &cfg.profiles {
                    let marker = if name == &cfg.active_profile {
                        "*"
                    } else {
                        " "
                    };
                    println!(
                        "{marker} {:<16} domain={:<24} account={}",
                        name, p.base_domain, p.account_id
                    );
                }
            }
            Ok(())
        }
        ProfileAction::Use { name } => {
            if !cfg.profiles.contains_key(&name) {
                return Err(SimaError::Config(format!(
                    "profile '{name}' does not exist"
                )));
            }
            cfg.active_profile = name.clone();
            cfg.save(cfg_path)?;
            println!("Active profile set to '{name}'.");
            Ok(())
        }
        ProfileAction::Add {
            name,
            account_id,
            zone_id,
            base_domain,
            team_domain,
        } => {
            cfg.profiles.insert(
                name.clone(),
                ProfileConfig {
                    account_id,
                    zone_id,
                    base_domain,
                    team_domain,
                    ..Default::default()
                },
            );
            if cfg.profiles.len() == 1 {
                cfg.active_profile = name.clone();
            }
            cfg.save(cfg_path)?;
            println!("Added profile '{name}'.");
            Ok(())
        }
        ProfileAction::Remove { name } => {
            if cfg.profiles.remove(&name).is_none() {
                return Err(SimaError::Config(format!("profile '{name}' not found")));
            }
            let _ = secrets::delete_secret(&name, SecretKind::CfApiToken);
            let _ = secrets::delete_secret(&name, SecretKind::CfServiceTokenSecret);
            cfg.save(cfg_path)?;
            println!("Removed profile '{name}' (and cleared any OS keyring secrets).");
            Ok(())
        }
    }
}

async fn run_doctor(profile: &ResolvedProfile, as_json: bool) -> Result<()> {
    let cloudflared = match tunnel::check_cloudflared_version().await {
        Ok(ver) => ver,
        Err(err) => format!("missing ({err})"),
    };
    let access_cache = match cfaccess::default_store_dir() {
        Some(dir) => {
            let state = cfaccess::check_cached_tokens(
                &dir,
                &profile.config.base_domain,
                chrono::Utc::now(),
            );
            format!("{state:?}")
        }
        None => "unavailable".into(),
    };
    let api_token_status = match build_cf_client(profile) {
        Ok(cf) => match cf.verify_token().await {
            Ok(v) => format!("valid ({})", v.status),
            Err(e) => format!("error ({e})"),
        },
        Err(_) => "not configured".into(),
    };

    let keyring = match secrets::status() {
        KeyringStatus::Available => "available".into(),
        KeyringStatus::Unavailable(reason) => format!("unavailable ({reason})"),
    };

    let stale_leases = share::default_lease_dir()
        .map(|d| share::count_stale_leases(&d))
        .unwrap_or(0);

    let report = DoctorReport {
        profile: profile.name.clone(),
        base_domain: if profile.config.base_domain.is_empty() {
            "(not set)".into()
        } else {
            profile.config.base_domain.clone()
        },
        account_id_set: !profile.config.account_id.is_empty(),
        zone_id_set: !profile.config.zone_id.is_empty(),
        keyring,
        api_token_source: format!("{:?}", profile.api_token_source).to_lowercase(),
        api_token_status,
        cloudflared,
        access_cache,
        stale_leases,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("sima doctor");
        println!("  profile     : {}", report.profile);
        println!("  base_domain : {}", report.base_domain);
        println!(
            "  account/zone: account={} zone={}",
            report.account_id_set, report.zone_id_set
        );
        println!("  keyring     : {}", report.keyring);
        println!(
            "  api_token   : {} (source={})",
            report.api_token_status, report.api_token_source
        );
        println!("  cloudflared : {}", report.cloudflared);
        println!("  access      : {}", report.access_cache);
        if report.stale_leases > 0 {
            println!(
                "  ephemeral   : {} stale lease(s) (run `sima share --gc` to clean up)",
                report.stale_leases
            );
        } else {
            println!("  ephemeral   : 0 stale leases");
        }
    }
    Ok(())
}

async fn run_tunnel(profile: &ResolvedProfile, action: TunnelAction, as_json: bool) -> Result<()> {
    match action {
        TunnelAction::Bootstrap {
            name,
            format,
            ssh_target,
        } => {
            if let Some(target) = ssh_target {
                let cf = build_cf_client(profile)?;
                let t = cf
                    .find_tunnel(&name)
                    .await?
                    .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{name}' not found")))?;
                let token = cf.get_tunnel_token(&t.id).await?;
                println!(
                    "Pushing 0600 tunnel token and bootstrapping '{}' on {} ({format:?})...",
                    t.name, target
                );
                bootstrap::push_over_ssh(&target, &t.name, &token, format).await?;
                println!(
                    "Bootstrapped cloudflared for tunnel '{}' on {}.",
                    t.name, target
                );
            } else {
                println!("{}", bootstrap::render_snippet(&name, format));
            }
            Ok(())
        }
        TunnelAction::Create { name } => {
            let cf = build_cf_client(profile)?;
            let created = cf.create_tunnel(&name).await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&created)?);
            } else {
                println!("Created remotely-managed tunnel '{}'", created.name);
                println!("  id    : {}", created.id);
                if let Some(tok) = &created.token {
                    println!("  token : {tok}");
                }
                println!(
                    "  next  : run `sima tunnel bootstrap {}` to install cloudflared on your host",
                    created.name
                );
            }
            Ok(())
        }
        TunnelAction::List => {
            let cf = build_cf_client(profile)?;
            let tunnels = cf.list_tunnels().await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&tunnels)?);
            } else if tunnels.is_empty() {
                println!("No active tunnels found.");
            } else {
                println!(
                    "{:<22} {:<10} {:<12} {:<6} ID",
                    "NAME", "STATUS", "CONFIG", "CONNS"
                );
                for t in tunnels {
                    println!(
                        "{:<22} {:<10} {:<12} {:<6} {}",
                        t.name,
                        derive_tunnel_status(&t),
                        t.config_src.as_deref().unwrap_or("unknown"),
                        t.connections.len(),
                        t.id
                    );
                }
            }
            Ok(())
        }
        TunnelAction::Info { name } => {
            let cf = build_cf_client(profile)?;
            let t = cf
                .find_tunnel(&name)
                .await?
                .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{name}' not found")))?;
            let cfg = cf.get_tunnel_configuration(&t.id).await.ok();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tunnel": t,
                        "configuration": cfg,
                    }))?
                );
            } else {
                println!("Tunnel: {} ({})", t.name, t.id);
                println!("  status     : {}", derive_tunnel_status(&t));
                println!(
                    "  config_src : {}",
                    t.config_src.as_deref().unwrap_or("unknown")
                );
                println!("  connections: {}", t.connections.len());
                for c in &t.connections {
                    println!(
                        "    - colo={} origin_ip={} version={} pending_reconnect={}",
                        c.colo_name.as_deref().unwrap_or("-"),
                        c.origin_ip.as_deref().unwrap_or("-"),
                        c.client_version.as_deref().unwrap_or("-"),
                        c.is_pending_reconnect
                    );
                }
                if let Some(conf) = cfg {
                    println!("  ingress rules:");
                    for r in conf.config.ingress {
                        println!(
                            "    - {} -> {}",
                            r.hostname.as_deref().unwrap_or("(catch-all)"),
                            r.service
                        );
                    }
                }
            }
            Ok(())
        }
        TunnelAction::Token { name } => {
            let cf = build_cf_client(profile)?;
            let t = cf
                .find_tunnel(&name)
                .await?
                .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{name}' not found")))?;
            let token = cf.get_tunnel_token(&t.id).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tunnel_id": t.id,
                        "token": token,
                    }))?
                );
            } else {
                println!("{token}");
            }
            Ok(())
        }
        TunnelAction::Delete { name, force } => {
            let cf = build_cf_client(profile)?;
            let t = cf
                .find_tunnel(&name)
                .await?
                .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{name}' not found")))?;
            cf.delete_tunnel(&t.id, force).await?;
            println!("Deleted tunnel '{}' ({}).", t.name, t.id);
            Ok(())
        }
    }
}

async fn run_resource(
    profile: &ResolvedProfile,
    action: ResourceAction,
    as_json: bool,
) -> Result<()> {
    let cf = build_cf_client(profile)?;
    match action {
        ResourceAction::Add {
            name,
            tunnel,
            service,
            hostname,
            access,
            policies,
            browser_terminal,
            ssh_user,
            save,
        } => {
            if profile.config.zone_id.is_empty() {
                return Err(SimaError::Config(
                    "zone_id is required to create DNS CNAME records (set SIMA_CF_ZONE_ID or run `sima init`)"
                        .into(),
                ));
            }
            let host = hostname.unwrap_or_else(|| format!("{name}.{}", profile.config.base_domain));
            let req = AddResourceRequest {
                name,
                tunnel,
                service,
                hostname: host,
                zone_id: profile.config.zone_id.clone(),
                base_domain: profile.config.base_domain.clone(),
                access,
                policies,
                browser_terminal,
            };
            let outcome = ops::add_resource(&cf, &req).await?;
            if save {
                save_resource_to_manifest(
                    Path::new("sima.yaml"),
                    &profile.name,
                    &req,
                    &outcome.tunnel_name,
                    ssh_user,
                )?;
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                for w in &outcome.warnings {
                    eprintln!("warning: {w}");
                }
                println!("Published resource '{}'", outcome.name);
                println!("  hostname : {}", outcome.hostname);
                println!(
                    "  tunnel   : {} ({})",
                    outcome.tunnel_name, outcome.tunnel_id
                );
                println!("  dns      : {} (proxied CNAME)", outcome.dns_record_id);
                match &outcome.access_app_id {
                    Some(id) => println!("  access   : protected (app_id={id})"),
                    None => println!("  access   : Public (no --access flag passed)"),
                }
            }
            Ok(())
        }
        ResourceAction::List { tunnel } => {
            let state = discover_live_state(&cf, &profile.config.base_domain).await?;
            let items: Vec<&DiscoveredResource> = state
                .resources
                .iter()
                .filter(|r| {
                    tunnel
                        .as_deref()
                        .is_none_or(|t| r.tunnel_name.eq_ignore_ascii_case(t) || r.tunnel_id == t)
                })
                .collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                for w in &state.warnings {
                    eprintln!("warning: {w}");
                }
                if items.is_empty() {
                    println!("No published resources found.");
                } else {
                    println!(
                        "{:<18} {:<7} {:<9} {:<16} {:<26} SERVICE",
                        "NAME", "PROTO", "EXPOSURE", "TUNNEL", "HOSTNAME"
                    );
                    for r in items {
                        println!(
                            "{:<18} {:<7} {:<9} {:<16} {:<26} {}",
                            r.name,
                            format!("{:?}", r.protocol).to_uppercase(),
                            if r.is_protected() { "Access" } else { "Public" },
                            r.tunnel_name,
                            r.hostname,
                            r.service
                        );
                    }
                }
            }
            Ok(())
        }
        ResourceAction::Info { name } => {
            let state = discover_live_state(&cf, &profile.config.base_domain).await?;
            let res = state
                .resources
                .into_iter()
                .find(|r| {
                    r.name.eq_ignore_ascii_case(&name) || r.hostname.eq_ignore_ascii_case(&name)
                })
                .ok_or_else(|| SimaError::Tunnel(format!("resource '{name}' not found")))?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Resource: {}", res.name);
                println!("  hostname : {}", res.hostname);
                println!("  service  : {} ({:?})", res.service, res.protocol);
                println!(
                    "  tunnel   : {} ({}) [{}]",
                    res.tunnel_name, res.tunnel_id, res.tunnel_status
                );
                if let Some(app_id) = &res.access_app_id {
                    println!(
                        "  access   : Access app {app_id} (policies={:?}, browser_terminal={})",
                        res.access_policies, res.browser_terminal
                    );
                } else {
                    println!("  access   : Public (unprotected)");
                }
            }
            Ok(())
        }
        ResourceAction::Protect {
            name,
            policies,
            browser_terminal,
        } => {
            let app = protect_resource(
                &cf,
                &profile.config.base_domain,
                &name,
                &policies,
                browser_terminal,
            )
            .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&app)?);
            } else {
                println!(
                    "Protected '{}' with Access app {} ({}).",
                    name, app.name, app.id
                );
            }
            Ok(())
        }
        ResourceAction::Unprotect { name } => {
            let removed = unprotect_resource(&cf, &profile.config.base_domain, &name).await?;
            if removed {
                println!("Removed Cloudflare Access protection from '{name}' (now Public).");
            } else {
                println!("Resource '{name}' is already Public.");
            }
            Ok(())
        }
        ResourceAction::Remove { name, keep_dns } => {
            let res = remove_resource(
                &cf,
                &profile.config.zone_id,
                &profile.config.base_domain,
                &name,
                keep_dns,
            )
            .await?;
            println!(
                "Removed resource '{}' ({}) from tunnel '{}'.",
                res.name, res.hostname, res.tunnel_name
            );
            Ok(())
        }
    }
}

async fn run_net(profile: &ResolvedProfile, action: NetAction, as_json: bool) -> Result<()> {
    let cf = build_cf_client(profile)?;
    match action {
        NetAction::Route { action } => match action {
            RouteAction::List => {
                let routes = cf.list_cidr_routes().await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&routes)?);
                } else if routes.is_empty() {
                    println!("No private network CIDR routes found.");
                } else {
                    println!("{:<20} {:<38} COMMENT", "CIDR", "TUNNEL_ID");
                    for r in routes {
                        println!(
                            "{:<20} {:<38} {}",
                            r.network,
                            r.tunnel_id,
                            r.comment.as_deref().unwrap_or("")
                        );
                    }
                }
                Ok(())
            }
            RouteAction::Add {
                cidr,
                tunnel,
                vnet,
                comment,
            } => {
                let t = cf
                    .find_tunnel(&tunnel)
                    .await?
                    .ok_or_else(|| SimaError::Tunnel(format!("tunnel '{tunnel}' not found")))?;
                let vnet_id = if let Some(vn) = vnet {
                    let vnets = cf.list_virtual_networks().await?;
                    let matched = vnets
                        .into_iter()
                        .find(|v| v.id == vn || v.name.eq_ignore_ascii_case(&vn))
                        .ok_or_else(|| {
                            SimaError::Config(format!("virtual network '{vn}' not found"))
                        })?;
                    Some(matched.id)
                } else {
                    None
                };
                let created = cf
                    .create_cidr_route(&cidr, &t.id, vnet_id.as_deref(), comment.as_deref())
                    .await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&created)?);
                } else {
                    println!(
                        "Added CIDR route {} via tunnel '{}'.",
                        created.network, t.name
                    );
                }
                Ok(())
            }
            RouteAction::Remove { cidr, vnet } => {
                let routes = cf.list_cidr_routes().await?;
                let route = routes
                    .into_iter()
                    .find(|r| {
                        r.network == cidr
                            && vnet
                                .as_deref()
                                .is_none_or(|v| r.virtual_network_id.as_deref() == Some(v))
                    })
                    .ok_or_else(|| SimaError::Tunnel(format!("CIDR route '{cidr}' not found")))?;
                let id = route
                    .id
                    .ok_or_else(|| SimaError::Tunnel(format!("CIDR route '{cidr}' missing id")))?;
                cf.delete_cidr_route(&id).await?;
                println!("Removed CIDR route '{cidr}'.");
                Ok(())
            }
        },
        NetAction::Vnet { action } => match action {
            VnetAction::List => {
                let vnets = cf.list_virtual_networks().await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&vnets)?);
                } else {
                    for v in vnets {
                        let def = if v.is_default_network {
                            " (default)"
                        } else {
                            ""
                        };
                        println!("{:<22} {}{}", v.name, v.id, def);
                    }
                }
                Ok(())
            }
            VnetAction::Create { name, comment } => {
                let created = cf.create_virtual_network(&name, comment.as_deref()).await?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&created)?);
                } else {
                    println!(
                        "Created virtual network '{}' ({}).",
                        created.name, created.id
                    );
                }
                Ok(())
            }
            VnetAction::Delete { name } => {
                let vnets = cf.list_virtual_networks().await?;
                let v = vnets
                    .into_iter()
                    .find(|v| v.id == name || v.name.eq_ignore_ascii_case(&name))
                    .ok_or_else(|| {
                        SimaError::Config(format!("virtual network '{name}' not found"))
                    })?;
                cf.delete_virtual_network(&v.id).await?;
                println!("Deleted virtual network '{}'.", v.name);
                Ok(())
            }
        },
    }
}

async fn run_access(
    profile: &ResolvedProfile,
    action: AccessAction,
    as_json: bool,
    non_interactive: bool,
) -> Result<()> {
    match action {
        AccessAction::Login { resource } => {
            let target = match resource {
                Some(r) if r.contains('.') => r,
                Some(r) => format!("{r}.{}", profile.config.base_domain),
                None => {
                    let cf = build_cf_client(profile)?;
                    let state = discover_live_state(&cf, &profile.config.base_domain).await?;
                    state
                        .resources
                        .into_iter()
                        .find(|r| r.is_protected())
                        .map(|r| r.hostname)
                        .ok_or_else(|| {
                            SimaError::Config(
                                "no Access-protected resource found; pass a hostname explicitly"
                                    .into(),
                            )
                        })?
                }
            };
            cfaccess::login(&target, non_interactive, |url| {
                eprintln!("Open this URL to complete Cloudflare Access login:\n  {url}");
            })
            .await?;
            println!("Cloudflare Access login succeeded for {target}.");
            Ok(())
        }
        AccessAction::Status => {
            let dir = cfaccess::default_store_dir()
                .ok_or_else(|| SimaError::Config("cannot locate ~/.cloudflared".into()))?;
            let state = cfaccess::check_cached_tokens(
                &dir,
                &profile.config.base_domain,
                chrono::Utc::now(),
            );
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "auth_mode": profile.config.auth_mode,
                        "cached_token_state": format!("{state:?}"),
                        "service_token_present": service_token_from_profile(profile).is_some(),
                    }))?
                );
            } else {
                println!("Auth mode   : {:?}", profile.config.auth_mode);
                println!("Cache state : {state:?}");
                if service_token_from_profile(profile).is_some() {
                    println!("Service tok : configured (passed via env vars only)");
                }
            }
            Ok(())
        }
        AccessAction::Logout { all } => {
            let dir = cfaccess::default_store_dir()
                .ok_or_else(|| SimaError::Config("cannot locate ~/.cloudflared".into()))?;
            let host = if all || profile.config.base_domain.is_empty() {
                None
            } else {
                Some(profile.config.base_domain.as_str())
            };
            let removed = cfaccess::clear_cached_tokens(&dir, host)?;
            println!(
                "Cleared {removed} cached token file(s) from {}.",
                dir.display()
            );
            Ok(())
        }
        AccessAction::Policy { action } => {
            let cf = build_cf_client(profile)?;
            match action {
                PolicyAction::List => {
                    let policies = cf.list_access_policies().await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&policies)?);
                    } else {
                        println!("{:<24} {:<14} ID", "NAME", "DECISION");
                        for p in policies {
                            println!("{:<24} {:<14} {}", p.name, p.decision, p.id);
                        }
                    }
                    Ok(())
                }
                PolicyAction::Create {
                    name,
                    decision,
                    emails,
                    email_domains,
                    service_tokens,
                } => {
                    let mut include = Vec::new();
                    for email in emails {
                        include.push(serde_json::json!({ "email": { "email": email } }));
                    }
                    for domain in email_domains {
                        include.push(serde_json::json!({ "email_domain": { "domain": domain } }));
                    }
                    for token_id in service_tokens {
                        include
                            .push(serde_json::json!({ "service_token": { "token_id": token_id } }));
                    }
                    if include.is_empty() {
                        if decision == "allow" && !profile.config.base_domain.is_empty() {
                            include.push(serde_json::json!({
                                "email_domain": { "domain": profile.config.base_domain }
                            }));
                        } else {
                            include.push(serde_json::json!({ "everyone": {} }));
                        }
                    }
                    let created = cf
                        .create_access_policy(&name, &decision, include, vec![], vec![])
                        .await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&created)?);
                    } else {
                        println!(
                            "Created reusable Access policy '{}' ({}) [{}].",
                            created.name, created.id, created.decision
                        );
                    }
                    Ok(())
                }
                PolicyAction::Delete { name } => {
                    let policies = cf.list_access_policies().await?;
                    let p = policies
                        .into_iter()
                        .find(|p| p.id == name || p.name.eq_ignore_ascii_case(&name))
                        .ok_or_else(|| {
                            SimaError::Config(format!("Access policy '{name}' not found"))
                        })?;
                    cf.delete_access_policy(&p.id).await?;
                    println!("Deleted Access policy '{}'.", p.name);
                    Ok(())
                }
            }
        }
        AccessAction::Token { action } => {
            let cf = build_cf_client(profile)?;
            match action {
                ServiceTokenAction::List => {
                    let tokens = cf.list_service_tokens().await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&tokens)?);
                    } else {
                        println!("{:<24} {:<36} EXPIRES", "NAME", "CLIENT_ID");
                        for t in tokens {
                            println!(
                                "{:<24} {:<36} {}",
                                t.name,
                                t.client_id,
                                t.expires_at.as_deref().unwrap_or("-")
                            );
                        }
                    }
                    Ok(())
                }
                ServiceTokenAction::Create { name, duration } => {
                    let tok = cf.create_service_token(&name, &duration).await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&tok)?);
                    } else {
                        println!(
                            "Created Service Token '{}' (save secret now — shown once):",
                            tok.name
                        );
                        println!("  CF_SERVICE_TOKEN_ID={}", tok.client_id);
                        if let Some(sec) = tok.client_secret {
                            println!("  CF_SERVICE_TOKEN_SECRET={sec}");
                        }
                    }
                    Ok(())
                }
                ServiceTokenAction::Refresh { name } => {
                    let tokens = cf.list_service_tokens().await?;
                    let tok = tokens
                        .into_iter()
                        .find(|t| t.id == name || t.name.eq_ignore_ascii_case(&name))
                        .ok_or_else(|| {
                            SimaError::Config(format!("service token '{name}' not found"))
                        })?;
                    let refreshed = cf.refresh_service_token(&tok.id).await?;
                    println!(
                        "Refreshed service token '{}' (new expires_at: {}).",
                        refreshed.name,
                        refreshed.expires_at.as_deref().unwrap_or("-")
                    );
                    Ok(())
                }
                ServiceTokenAction::Delete { name } => {
                    let tokens = cf.list_service_tokens().await?;
                    let tok = tokens
                        .into_iter()
                        .find(|t| t.id == name || t.name.eq_ignore_ascii_case(&name))
                        .ok_or_else(|| {
                            SimaError::Config(format!("service token '{name}' not found"))
                        })?;
                    cf.delete_service_token(&tok.id).await?;
                    println!("Deleted service token '{}'.", tok.name);
                    Ok(())
                }
            }
        }
        AccessAction::SshCa { action } => {
            let cf = build_cf_client(profile)?;
            match action {
                SshCaAction::List => {
                    let cas = cf.list_ssh_cas().await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&cas)?);
                    } else if cas.is_empty() {
                        println!(
                            "No Cloudflare SSH CA configured. Run `sima access ssh-ca generate`."
                        );
                    } else {
                        for ca in cas {
                            println!("ID: {}\n{}\n", ca.id, ca.public_key);
                        }
                    }
                    Ok(())
                }
                SshCaAction::Generate => {
                    let ca = cf.generate_ssh_ca().await?;
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&ca)?);
                    } else {
                        println!(
                            "Generated Cloudflare SSH CA ({}):\n{}",
                            ca.id, ca.public_key
                        );
                        println!(
                            "\nAdd to /etc/ssh/ca.pub on origin hosts and set `TrustedUserCAKeys /etc/ssh/ca.pub`."
                        );
                    }
                    Ok(())
                }
            }
        }
    }
}

async fn resolve_target_resource(
    profile: &ResolvedProfile,
    resource_ref: &str,
) -> Result<(String, Protocol, bool)> {
    if let Ok(cf) = build_cf_client(profile)
        && let Ok(state) = discover_live_state(&cf, &profile.config.base_domain).await
        && let Some(found) = state.resources.into_iter().find(|r| {
            r.name.eq_ignore_ascii_case(resource_ref)
                || r.hostname.eq_ignore_ascii_case(resource_ref)
        })
    {
        let protected = found.is_protected();
        return Ok((found.hostname, found.protocol, protected));
    }

    let hostname = if resource_ref.contains('.') {
        resource_ref.to_string()
    } else if !profile.config.base_domain.is_empty() {
        format!("{resource_ref}.{}", profile.config.base_domain)
    } else {
        return Err(SimaError::Config(format!(
            "cannot resolve resource '{resource_ref}': configure base_domain or pass full hostname"
        )));
    };
    Ok((hostname, Protocol::Ssh, false))
}

/// Ensure a cached Access token exists if the resource is protected and no Service Token is set.
/// Returns `Ok(true)` if an interactive browser login was just performed.
async fn ensure_access_if_needed(
    hostname: &str,
    protected: bool,
    service_token: Option<&ServiceTokenCredentials>,
    non_interactive: bool,
) -> Result<bool> {
    if !protected || service_token.is_some() {
        return Ok(false);
    }
    if let Some(dir) = cfaccess::default_store_dir()
        && cfaccess::check_cached_tokens(&dir, hostname, chrono::Utc::now()).login_required()
    {
        cfaccess::login(hostname, non_interactive, |url| {
            eprintln!("Cloudflare Access login required — open:\n  {url}");
        })
        .await?;
        return Ok(true);
    }
    Ok(false)
}

fn resolve_effective_ssh_user(
    cli_user: Option<&str>,
    prefix_user: Option<&str>,
    target: &str,
    hostname: &str,
) -> Option<String> {
    cli_user
        .map(str::to_string)
        .or_else(|| prefix_user.map(str::to_string))
        .or_else(|| lookup_manifest_ssh_user(Path::new("sima.yaml"), target))
        .or_else(|| lookup_manifest_ssh_user(Path::new("sima.yaml"), hostname))
}

async fn start_forwarder_with_access_retry(
    proto: ForwardProtocol,
    hostname: &str,
    port: u16,
    service_token: Option<&ServiceTokenCredentials>,
    protected: bool,
    non_interactive: bool,
    mut logged_in_once: bool,
) -> Result<Forwarder> {
    loop {
        match Forwarder::start(proto, hostname, port, service_token, protected).await {
            Ok(fwd) => return Ok(fwd),
            Err(SimaError::AccessLoginRequired { hostname: h }) => {
                if logged_in_once {
                    return Err(SimaError::AccessPolicyDenied { hostname: h });
                }
                cfaccess::login(&h, non_interactive, |url| {
                    eprintln!("Cloudflare Access login required — open:\n  {url}");
                })
                .await?;
                logged_in_once = true;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn run_connect(
    profile: &ResolvedProfile,
    resource: &str,
    cli_user: Option<&str>,
    raw: bool,
    local_specs: &[String],
    remote_specs: &[String],
    non_interactive: bool,
) -> Result<()> {
    let (prefix_user, target) = ssh::parse_user_and_target(resource);
    let (hostname, proto, protected) = resolve_target_resource(profile, &target).await?;
    let ssh_user = resolve_effective_ssh_user(cli_user, prefix_user.as_deref(), &target, &hostname);
    let svc_tok = service_token_from_profile(profile);
    let logged_in_once =
        ensure_access_if_needed(&hostname, protected, svc_tok.as_ref(), non_interactive).await?;

    match proto {
        Protocol::Ssh => {
            let locals: Vec<_> = local_specs
                .iter()
                .map(|s| ssh::parse_forward_rule(s))
                .collect::<Result<Vec<_>>>()?;
            let remotes: Vec<_> = remote_specs
                .iter()
                .map(|s| ssh::parse_forward_rule(s))
                .collect::<Result<Vec<_>>>()?;
            if raw {
                let code = ssh::run_openssh_proxy(
                    &hostname,
                    ssh_user.as_deref(),
                    &locals,
                    &remotes,
                    &[],
                    svc_tok.as_ref(),
                )
                .await?;
                if code != 0 {
                    return Err(SimaError::Ssh(format!("ssh exited with status {code}")));
                }
                return Ok(());
            }
            let effective_user = ssh_user.unwrap_or_else(ssh::default_ssh_username);
            run_russh_cli_session(
                &hostname,
                &effective_user,
                protected,
                svc_tok,
                &locals,
                &remotes,
                non_interactive,
                logged_in_once,
            )
            .await
        }
        Protocol::Tcp | Protocol::Rdp => {
            let fproto = if proto == Protocol::Rdp {
                ForwardProtocol::Rdp
            } else {
                ForwardProtocol::Tcp
            };
            let mut fwd = start_forwarder_with_access_retry(
                fproto,
                &hostname,
                0,
                svc_tok.as_ref(),
                protected,
                non_interactive,
                logged_in_once,
            )
            .await?;
            println!(
                "Forwarding {} on 127.0.0.1:{} (press Ctrl+C to stop)",
                hostname, fwd.local_port
            );
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    fwd.close().await;
                }
                _ = fwd.wait() => {}
            }
            Ok(())
        }
        Protocol::Http | Protocol::Https => {
            let url = format!("https://{hostname}");
            if non_interactive {
                let token = tunnel::fetch_access_token(&hostname).await?;
                println!("{token}");
            } else {
                println!("Opening {url}...");
                cfaccess::open_browser(&url)?;
            }
            Ok(())
        }
        other => Err(SimaError::Tunnel(format!(
            "direct connect for protocol '{other:?}' is not yet supported; use `sima forward`"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_russh_cli_session(
    hostname: &str,
    user: &str,
    protected: bool,
    service_token: Option<ServiceTokenCredentials>,
    locals: &[ssh::ForwardRule],
    remotes: &[ssh::ForwardRule],
    non_interactive: bool,
    mut logged_in_once: bool,
) -> Result<()> {
    let (cols, rows) = crossterm::terminal::size().unwrap_or((100, 30));

    let mut policy = HostKeyPolicy::Strict;
    let mut secret_input: Option<String> = None;
    let mut session = loop {
        let params = RusshConnectParams {
            hostname: hostname.to_string(),
            user: user.to_string(),
            password: secret_input.clone(),
            key_passphrase: secret_input.clone(),
            cols,
            rows,
            host_key_policy: policy,
            service_token: service_token.clone(),
            check_access: protected,
        };
        match RusshSession::connect(params).await {
            Ok(s) => break s,
            Err(SimaError::HostKeyUnknown {
                hostname: h,
                algorithm,
                fingerprint,
            }) => {
                if non_interactive {
                    return Err(SimaError::HostKeyUnknown {
                        hostname: h,
                        algorithm,
                        fingerprint,
                    });
                }
                eprintln!(
                    "Unknown SSH host key for {h}:22\n  algorithm  : {algorithm}\n  fingerprint: {fingerprint}"
                );
                let ans = prompt_line("Trust key? [s]ave / [o]nce / [c]ancel", "c")?;
                match ans.to_ascii_lowercase().as_str() {
                    "s" | "save" => policy = HostKeyPolicy::TrustAndSave,
                    "o" | "once" => policy = HostKeyPolicy::TrustOnce,
                    _ => return Err(SimaError::Ssh("host key rejected by user".into())),
                }
            }
            Err(SimaError::SshAuthRequired {
                hostname: h,
                user: u,
            }) => {
                if non_interactive {
                    return Err(SimaError::SshAuthRequired {
                        hostname: h,
                        user: u,
                    });
                }
                let secret = prompt_secret(&format!("SSH password or key passphrase for {u}@{h}"))?;
                secret_input = Some(secret);
            }
            Err(SimaError::AccessLoginRequired { hostname: h }) => {
                if logged_in_once {
                    return Err(SimaError::AccessPolicyDenied { hostname: h });
                }
                cfaccess::login(&h, non_interactive, |url| {
                    eprintln!("Cloudflare Access login required — open:\n  {url}");
                })
                .await?;
                logged_in_once = true;
            }
            Err(e) => return Err(e),
        }
    };

    for rule in locals {
        session.add_local_forward(rule.clone()).await?;
    }
    for rule in remotes {
        session.add_remote_forward(rule.clone()).await?;
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    let res: Result<()> = loop {
        for chunk in session.drain_output() {
            stdout.write_all(&chunk)?;
            stdout.flush()?;
        }
        if session.is_closed() {
            break Ok(());
        }
        if event::poll(Duration::from_millis(20))? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    if let Some(bytes) = crate::tui::session::key_to_vt_bytes(k.code, k.modifiers) {
                        session.send_bytes(bytes);
                    }
                    if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char(']') {
                        break Ok(());
                    }
                }
                Event::Resize(c, r) => session.resize(c, r),
                _ => {}
            }
        }
    };
    let _ = disable_raw_mode();
    session.disconnect().await;
    res
}

async fn run_forward(
    profile: &ResolvedProfile,
    resource: &str,
    port: u16,
    copy_addr: bool,
    command: &[String],
    non_interactive: bool,
) -> Result<()> {
    let (_, target) = ssh::parse_user_and_target(resource);
    let (hostname, proto, protected) = resolve_target_resource(profile, &target).await?;
    let svc_tok = service_token_from_profile(profile);
    let logged_in_once =
        ensure_access_if_needed(&hostname, protected, svc_tok.as_ref(), non_interactive).await?;

    let fproto = match proto {
        Protocol::Ssh => ForwardProtocol::Ssh,
        Protocol::Rdp => ForwardProtocol::Rdp,
        _ => ForwardProtocol::Tcp,
    };
    let mut fwd = start_forwarder_with_access_retry(
        fproto,
        &hostname,
        port,
        svc_tok.as_ref(),
        protected,
        non_interactive,
        logged_in_once,
    )
    .await?;

    let local_port_str = fwd.local_port.to_string();
    let local_addr = format!("127.0.0.1:{local_port_str}");
    let clip_note = if copy_addr {
        match clipboard::copy(&local_addr) {
            Ok(method) => format!(" (copied via {method})"),
            Err(e) => format!(" (clipboard unavailable: {e})"),
        }
    } else {
        String::new()
    };

    if command.is_empty() {
        println!("Forwarding {hostname} on {local_addr}{clip_note} (press Ctrl+C to stop)");
        tokio::select! {
            _ = share::wait_for_termination() => {
                fwd.close().await;
            }
            _ = fwd.wait() => {}
        }
        return Ok(());
    }

    eprintln!(
        "Forwarding {hostname} on {local_addr}{clip_note} while running `{}`",
        command.join(" ")
    );
    let env_vars = [
        ("SIMA_LOCAL_PORT", local_port_str.as_str()),
        ("SIMA_LOCAL_ADDR", local_addr.as_str()),
        ("SIMA_REMOTE_HOST", hostname.as_str()),
    ];
    let outcome = share::run_wrapped_command(command, &env_vars, fwd.wait()).await;
    fwd.close().await;

    match outcome? {
        WrapOutcome::ChildExited(0) | WrapOutcome::Interrupted => Ok(()),
        WrapOutcome::ChildExited(code) => Err(SimaError::Tunnel(format!(
            "wrapped command exited with status {code}"
        ))),
        WrapOutcome::TunnelExited => Err(SimaError::Tunnel(
            "local forwarder exited unexpectedly before wrapped command finished".into(),
        )),
    }
}

struct ShareCliArgs<'a> {
    target: Option<&'a str>,
    hostname: Option<&'a str>,
    managed: bool,
    quick: bool,
    access: bool,
    policies: &'a [String],
    browser_terminal: bool,
    copy: bool,
    gc: bool,
    command: &'a [String],
    as_json: bool,
}

async fn run_share(profile: &ResolvedProfile, args: ShareCliArgs<'_>) -> Result<()> {
    if args.gc {
        let cf = build_cf_client(profile)?;
        let lease_dir = share::default_lease_dir()?;
        let report = share::gc_stale_leases(&cf, &profile.name, &lease_dir).await?;
        if args.as_json && args.target.is_none() {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if report.cleaned.is_empty() && report.failures.is_empty() {
            eprintln!(
                "No stale ephemeral tunnel leases to clean ({} active).",
                report.skipped_alive
            );
        } else {
            for item in &report.cleaned {
                eprintln!("Cleaned stale ephemeral tunnel: {item}");
            }
            for err in &report.failures {
                eprintln!("warning: failed to clean stale lease: {err}");
            }
        }
        if args.target.is_none() {
            if !report.failures.is_empty() {
                return Err(SimaError::Tunnel(format!(
                    "gc finished with {} failure(s)",
                    report.failures.len()
                )));
            }
            return Ok(());
        }
    }

    let raw_target = args.target.ok_or_else(|| {
        SimaError::Config("share target is required (or pass `--gc` to clean stale leases)".into())
    })?;
    let normalized = share::normalize_target(raw_target)?;
    let mode = share::resolve_share_mode(
        &normalized,
        args.quick,
        args.managed,
        args.hostname.is_some(),
        args.access,
    )?;

    match mode {
        ShareMode::Quick => {
            eprintln!(
                "Starting Quick Tunnel (*.trycloudflare.com) -> {}...",
                normalized.service
            );
            let mut tun = QuickTunnel::start(&normalized.service).await?;
            let public_url = tun.public_url.clone();
            let hostname = tun.hostname.clone();
            let clip_note = if args.copy {
                match clipboard::copy(&public_url) {
                    Ok(m) => format!(" (copied via {m})"),
                    Err(e) => format!(" (clipboard unavailable: {e})"),
                }
            } else {
                String::new()
            };

            if args.command.is_empty() {
                if args.as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "mode": "quick",
                            "service": normalized.service,
                            "public_url": public_url,
                            "hostname": hostname,
                        }))?
                    );
                } else {
                    println!("Temporary tunnel live: {public_url}{clip_note}");
                    println!("  origin : {}", normalized.service);
                    println!("  mode   : quick (trycloudflare.com — press Ctrl+C to close)");
                }
                tokio::select! {
                    _ = share::wait_for_termination() => {
                        eprintln!("\nClosing temporary tunnel...");
                        tun.close().await;
                    }
                    _ = tun.wait() => {}
                }
                Ok(())
            } else {
                eprintln!(
                    "Temporary tunnel live: {public_url}{clip_note} -> {} (running `{}`)",
                    normalized.service,
                    args.command.join(" ")
                );
                let env_vars = [
                    ("SIMA_PUBLIC_URL", public_url.as_str()),
                    ("SIMA_PUBLIC_HOST", hostname.as_str()),
                    ("SIMA_SHARE_MODE", mode.as_str()),
                ];
                let outcome = share::run_wrapped_command(args.command, &env_vars, tun.wait()).await;
                eprintln!("Closing temporary tunnel...");
                tun.close().await;
                finish_wrap_outcome(outcome?)
            }
        }
        ShareMode::Managed => {
            let cf = build_cf_client(profile)?;
            let lease_dir = share::default_lease_dir()?;
            eprintln!(
                "Provisioning ephemeral managed tunnel -> {}...",
                normalized.service
            );
            let req = EphemeralShareRequest {
                service: normalized.service.clone(),
                is_http: normalized.is_http,
                hostname: args.hostname.map(str::to_string),
                base_domain: profile.config.base_domain.clone(),
                zone_id: profile.config.zone_id.clone(),
                profile_name: profile.name.clone(),
                access: args.access,
                policies: args.policies.to_vec(),
                browser_terminal: args.browser_terminal,
            };
            let mut tun = EphemeralTunnel::start(&cf, &req, &lease_dir).await?;
            for w in &tun.warnings {
                eprintln!("warning: {w}");
            }
            let public_url = tun.public_url.clone();
            let hostname = tun.lease.hostname.clone();
            let tunnel_name = tun.lease.tunnel_name.clone();
            let access_app_id = tun.lease.access_app_id.clone();
            let clip_note = if args.copy {
                match clipboard::copy(&public_url) {
                    Ok(m) => format!(" (copied via {m})"),
                    Err(e) => format!(" (clipboard unavailable: {e})"),
                }
            } else {
                String::new()
            };

            if args.command.is_empty() {
                if args.as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "mode": "managed",
                            "tunnel": tunnel_name,
                            "tunnel_id": tun.lease.tunnel_id,
                            "service": normalized.service,
                            "public_url": public_url,
                            "hostname": hostname,
                            "access_app_id": access_app_id,
                        }))?
                    );
                } else {
                    println!("Temporary tunnel live: {public_url}{clip_note}");
                    println!("  origin : {}", normalized.service);
                    println!("  tunnel : {tunnel_name} (ephemeral — auto-cleaned on exit)");
                    match &access_app_id {
                        Some(id) => println!("  access : protected (app_id={id})"),
                        None => println!("  access : Public (no --access flag passed)"),
                    }
                    println!("  press Ctrl+C to tear down");
                }
                tokio::select! {
                    _ = share::wait_for_termination() => {
                        eprintln!("\nTearing down ephemeral tunnel '{tunnel_name}'...");
                    }
                    _ = tun.wait() => {
                        eprintln!("cloudflared exited; tearing down ephemeral tunnel '{tunnel_name}'...");
                    }
                }
                let cleanup_errs = tun.close(&cf).await;
                report_cleanup_errors(&cleanup_errs);
                Ok(())
            } else {
                eprintln!(
                    "Temporary tunnel live: {public_url}{clip_note} -> {} (running `{}`)",
                    normalized.service,
                    args.command.join(" ")
                );
                let env_vars = [
                    ("SIMA_PUBLIC_URL", public_url.as_str()),
                    ("SIMA_PUBLIC_HOST", hostname.as_str()),
                    ("SIMA_SHARE_MODE", mode.as_str()),
                ];
                let outcome = share::run_wrapped_command(args.command, &env_vars, tun.wait()).await;
                eprintln!("Tearing down ephemeral tunnel '{tunnel_name}'...");
                let cleanup_errs = tun.close(&cf).await;
                report_cleanup_errors(&cleanup_errs);
                finish_wrap_outcome(outcome?)
            }
        }
    }
}

fn report_cleanup_errors(errs: &[String]) {
    if errs.is_empty() {
        eprintln!("Ephemeral tunnel cleaned up.");
    } else {
        for e in errs {
            eprintln!("warning: teardown error: {e}");
        }
        eprintln!("Run `sima share --gc` to retry cleaning up remaining ephemeral resources.");
    }
}

fn finish_wrap_outcome(outcome: WrapOutcome) -> Result<()> {
    match outcome {
        WrapOutcome::ChildExited(0) | WrapOutcome::Interrupted => Ok(()),
        WrapOutcome::ChildExited(code) => Err(SimaError::Tunnel(format!(
            "wrapped command exited with status {code}"
        ))),
        WrapOutcome::TunnelExited => Err(SimaError::Tunnel(
            "temporary tunnel exited unexpectedly before wrapped command finished".into(),
        )),
    }
}

async fn run_exec(
    profile: &ResolvedProfile,
    resource: &str,
    cli_user: Option<&str>,
    command: &[String],
    non_interactive: bool,
) -> Result<()> {
    let (prefix_user, target) = ssh::parse_user_and_target(resource);
    let (hostname, _proto, protected) = resolve_target_resource(profile, &target).await?;
    let ssh_user = resolve_effective_ssh_user(cli_user, prefix_user.as_deref(), &target, &hostname);
    let svc_tok = service_token_from_profile(profile);
    ensure_access_if_needed(&hostname, protected, svc_tok.as_ref(), non_interactive).await?;
    let code = ssh::run_openssh_proxy(
        &hostname,
        ssh_user.as_deref(),
        &[],
        &[],
        command,
        svc_tok.as_ref(),
    )
    .await?;
    if code != 0 {
        return Err(SimaError::Ssh(format!("remote command exited with {code}")));
    }
    Ok(())
}

async fn run_ssh_config(profile: &ResolvedProfile, write: bool) -> Result<()> {
    let cf = build_cf_client(profile)?;
    let state = discover_live_state(&cf, &profile.config.base_domain).await?;
    let mut out = String::from("# Managed by sima — do not edit manually\n");
    for r in state
        .resources
        .into_iter()
        .filter(|r| r.protocol == Protocol::Ssh)
    {
        let ssh_user = lookup_manifest_ssh_user(Path::new("sima.yaml"), &r.name)
            .or_else(|| lookup_manifest_ssh_user(Path::new("sima.yaml"), &r.hostname));
        out.push_str(&ssh::render_ssh_config_entry(
            &r.name,
            &r.hostname,
            ssh_user.as_deref(),
        ));
        out.push('\n');
    }

    if write {
        let path = ssh::write_ssh_config_file(&out)?;
        println!("Wrote SSH config to {}", path.display());
        println!("Ensure `~/.ssh/config` contains:  Include config.d/sima.conf");
    } else {
        print!("{out}");
    }
    Ok(())
}

async fn run_export(profile: &ResolvedProfile, output: Option<&Path>) -> Result<()> {
    let cf = build_cf_client(profile)?;
    let live = discover_live_state(&cf, &profile.config.base_domain).await?;
    let manifest = export_manifest(&profile.name, &profile.config.base_domain, &live);
    let yaml = serde_yaml_ng::to_string(&manifest)?;
    if let Some(path) = output {
        std::fs::write(path, yaml)?;
        println!("Exported live Cloudflare state to {}", path.display());
    } else {
        print!("{yaml}");
    }
    Ok(())
}

async fn run_diff(
    profile: &ResolvedProfile,
    file: &Path,
    prune: bool,
    as_json: bool,
) -> Result<()> {
    let cf = build_cf_client(profile)?;
    let desired = Manifest::load(file)?;
    let live = discover_live_state(&cf, &desired.base_domain).await?;
    let diff = compute_diff(&desired, &live, prune);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&diff)?);
    } else if diff.is_empty() {
        println!(
            "No drift — live Cloudflare state matches {}.",
            file.display()
        );
    } else {
        for op in diff {
            match op {
                crate::manifest::DiffOp::Create {
                    kind,
                    target,
                    summary,
                } => println!("+ {kind} {target}: {summary}"),
                crate::manifest::DiffOp::Update {
                    kind,
                    target,
                    summary,
                } => println!("~ {kind} {target}: {summary}"),
                crate::manifest::DiffOp::Delete {
                    kind,
                    target,
                    summary,
                } => println!("- {kind} {target}: {summary}"),
            }
        }
    }
    Ok(())
}

async fn run_apply(
    profile: &ResolvedProfile,
    file: &Path,
    dry_run: bool,
    prune: bool,
    as_json: bool,
) -> Result<()> {
    let cf = build_cf_client(profile)?;
    let desired = Manifest::load(file)?;
    let report = apply_manifest(&cf, &profile.config.zone_id, &desired, dry_run, prune).await?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.planned.is_empty() {
        println!("Already in sync with {}.", file.display());
    } else if dry_run {
        println!(
            "Would apply {} change(s) from {}:",
            report.planned.len(),
            file.display()
        );
        for op in &report.planned {
            println!("  {op:?}");
        }
    } else {
        println!(
            "Applied {} of {} planned change(s) from {} ({} failure(s)):",
            report.applied.len(),
            report.planned.len(),
            file.display(),
            report.failures.len()
        );
        for op in &report.applied {
            println!("  OK   {op:?}");
        }
        for f in &report.failures {
            eprintln!("  FAIL {} {}: {}", f.kind, f.target, f.error);
        }
    }
    if report.has_failures() {
        return Err(SimaError::Tunnel(format!(
            "apply finished with {} failure(s); re-run `sima diff` to inspect remaining drift",
            report.failures.len()
        )));
    }
    Ok(())
}
