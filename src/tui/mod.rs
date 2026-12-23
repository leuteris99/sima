pub mod app;
pub mod session;
pub mod ui;

use crate::bootstrap;
use crate::cfaccess;
use crate::cli::BootstrapFormat;
use crate::cli::handlers::{build_cf_client, service_token_from_profile};
use crate::clipboard;
use crate::config::{AppConfig, ResolvedProfile};
use crate::error::{Result, SimaError};
use crate::manifest::{Manifest, Protocol};
use crate::ops::{
    self, AddResourceRequest, LiveState, apply_manifest, discover_live_state, export_manifest,
    lookup_manifest_ssh_user, protect_resource, remove_resource, unprotect_resource,
};
use crate::ssh::{self, HostKeyPolicy, RusshConnectParams, RusshSession};
use crate::tunnel::{ForwardProtocol, Forwarder};
use app::{
    ActiveForwardSummary, AddCidrRouteForm, App, CreatePolicyForm, CreateServiceTokenForm,
    CreateVnetForm, Modal, NewResourceForm, ProtectResourceForm, ResumeAfterLogin, Tab,
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use session::{ActiveSshView, AddForwardPrompt, key_to_vt_bytes, render_active_session};
use std::io;
use std::path::Path;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

struct BgForward {
    id: u64,
    resource_name: String,
    hostname: String,
    protocol: &'static str,
    local_port: u16,
    forwarder: Forwarder,
}

enum BgEvent {
    LiveRefreshed {
        task_id: u64,
        result: std::result::Result<LiveState, String>,
    },
    OpCompleted {
        task_id: u64,
        status: Option<String>,
        modal: Option<(String, String, Option<String>)>,
        refresh: bool,
    },
    TunnelTokenFetched {
        task_id: u64,
        tunnel_name: String,
        result: std::result::Result<String, String>,
    },
    RusshConnected {
        task_id: u64,
        hostname: String,
        user: String,
        protected: bool,
        policy: HostKeyPolicy,
        cols: u16,
        rows: u16,
        result: Result<RusshSession>,
    },
    ForwardStarted {
        task_id: u64,
        resource_name: String,
        hostname: String,
        protocol: ForwardProtocol,
        protected: bool,
        result: Result<Forwarder>,
    },
    AccessLoginUrl {
        login_id: u64,
        url: String,
    },
    AccessLoginDone {
        login_id: u64,
        hostname: String,
        resume: ResumeAfterLogin,
        result: Result<()>,
    },
}

enum PendingAction {
    None,
    CancelBusy,
    Refresh,
    SubmitNewResource(NewResourceForm),
    SubmitProtectResource(ProtectResourceForm),
    SubmitCreateTunnel(String),
    SubmitAddCidrRoute(AddCidrRouteForm),
    SubmitCreateVnet(CreateVnetForm),
    SubmitCreatePolicy(CreatePolicyForm),
    SubmitCreateServiceToken(CreateServiceTokenForm),
    RefreshSelectedServiceToken,
    ConfirmDelete {
        kind: String,
        target: String,
    },
    ToggleAccessSelected,
    SwitchProfile(String),
    CopySelected,
    CopyTunnelToken,
    CopyText {
        label: String,
        text: String,
    },
    OpenBrowser(String),
    ConnectSelected {
        raw_openssh: bool,
    },
    ToggleForwardSelected,
    StopAllForwards,
    ConnectRussh {
        hostname: String,
        user: String,
        protected: bool,
        policy: HostKeyPolicy,
        secret: Option<String>,
    },
    ExportManifest,
    ApplyManifest,
    StartAccessLogin {
        hostname: String,
        resume: ResumeAfterLogin,
    },
    CancelAccessLogin,
    AccessLogout,
}

struct RuntimeState {
    tx: mpsc::UnboundedSender<BgEvent>,
    rx: mpsc::UnboundedReceiver<BgEvent>,
    next_task_id: u64,
    busy_task: Option<(u64, JoinHandle<()>)>,
    next_login_id: u64,
    login_task: Option<(u64, JoinHandle<()>)>,
    next_fwd_id: u64,
    bg_forwards: Vec<BgForward>,
}

impl RuntimeState {
    fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self {
            tx,
            rx,
            next_task_id: 1,
            busy_task: None,
            next_login_id: 1,
            login_task: None,
            next_fwd_id: 1,
            bg_forwards: Vec::new(),
        }
    }

    fn spawn_busy<F>(&mut self, app: &mut App, label: impl Into<String>, fut_fn: F)
    where
        F: FnOnce(u64, mpsc::UnboundedSender<BgEvent>) -> JoinHandle<()>,
    {
        if let Some((_, old)) = self.busy_task.take() {
            old.abort();
        }
        let id = self.next_task_id;
        self.next_task_id += 1;
        app.busy_label = Some(label.into());
        let handle = fut_fn(id, self.tx.clone());
        self.busy_task = Some((id, handle));
    }

    fn is_current_task(&self, task_id: u64) -> bool {
        self.busy_task
            .as_ref()
            .is_some_and(|(active, _)| *active == task_id)
    }

    fn finish_task(&mut self, app: &mut App, task_id: u64) {
        if self.is_current_task(task_id) {
            self.busy_task = None;
            app.busy_label = None;
        }
    }

    fn cancel_busy(&mut self, app: &mut App) {
        if let Some((_, handle)) = self.busy_task.take() {
            handle.abort();
            app.busy_label = None;
            app.status_banner = "Cancelled in-flight operation".into();
        }
    }

    fn cancel_login(&mut self) {
        if let Some((_, handle)) = self.login_task.take() {
            handle.abort();
        }
    }

    fn sync_forwards(&mut self, app: &mut App) {
        let mut changed = false;
        let mut idx = 0;
        while idx < self.bg_forwards.len() {
            if !self.bg_forwards[idx].forwarder.is_alive() {
                let dead = self.bg_forwards.remove(idx);
                app.status_banner = format!(
                    "Background forward for {} (127.0.0.1:{}) ended",
                    dead.resource_name, dead.local_port
                );
                changed = true;
            } else {
                idx += 1;
            }
        }
        let summaries: Vec<ActiveForwardSummary> = self
            .bg_forwards
            .iter()
            .map(|f| ActiveForwardSummary {
                id: f.id,
                resource_name: f.resource_name.clone(),
                hostname: f.hostname.clone(),
                protocol: f.protocol,
                local_port: f.local_port,
            })
            .collect();
        if changed || summaries != app.active_forwards {
            app.active_forwards = summaries;
            app.rebuild_resource_rows();
        }
    }

    async fn shutdown(mut self) {
        if let Some((_, h)) = self.busy_task.take() {
            h.abort();
        }
        if let Some((_, h)) = self.login_task.take() {
            h.abort();
        }
        for fwd in self.bg_forwards.drain(..) {
            fwd.forwarder.close().await;
        }
    }
}

/// Launch the interactive Ratatui TUI with async Cloudflare API sync, embedded `russh` PTY
/// sessions, in-TUI Cloudflare Access login, and live background TCP/RDP forwards.
pub async fn run(profile: ResolvedProfile) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(profile);
    let mut active_ssh: Option<ActiveSshView> = None;
    let mut rt = RuntimeState::new();
    spawn_refresh(&mut rt, &mut app);

    let res = event_loop(&mut terminal, &mut app, &mut active_ssh, &mut rt).await;

    if let Some(view) = active_ssh.take() {
        view.session.disconnect().await;
    }
    rt.shutdown().await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    res
}

fn spawn_refresh(rt: &mut RuntimeState, app: &mut App) {
    let profile = app.profile.clone();
    match build_cf_client(&profile) {
        Ok(cf) => {
            let base_domain = profile.config.base_domain.clone();
            rt.spawn_busy(app, "Syncing Cloudflare state...", move |task_id, tx| {
                tokio::spawn(async move {
                    let result = discover_live_state(&cf, &base_domain)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(BgEvent::LiveRefreshed { task_id, result });
                })
            });
        }
        Err(_) => {
            app.busy_label = None;
            app.status_banner =
                "Not configured — run `sima init` or set SIMA_CF_API_TOKEN + SIMA_CF_ACCOUNT_ID"
                    .into();
            app.recompute_manifest_diff();
        }
    }
}

fn start_access_login_modal(
    rt: &mut RuntimeState,
    app: &mut App,
    hostname: String,
    resume: ResumeAfterLogin,
) {
    rt.cancel_login();
    let login_id = rt.next_login_id;
    rt.next_login_id += 1;
    app.modal = Modal::AccessLogin {
        hostname: hostname.clone(),
        url: None,
        resume: resume.clone(),
    };
    let tx = rt.tx.clone();
    let host_for_task = hostname.clone();
    let handle = tokio::spawn(async move {
        let tx_url = tx.clone();
        let res = cfaccess::login(&host_for_task, false, move |url| {
            let _ = tx_url.send(BgEvent::AccessLoginUrl {
                login_id,
                url: url.to_string(),
            });
        })
        .await;
        let _ = tx.send(BgEvent::AccessLoginDone {
            login_id,
            hostname: host_for_task,
            resume,
            result: res,
        });
    });
    rt.login_task = Some((login_id, handle));
}

fn resolve_tui_ssh_user(resource_name: &str, hostname: &str) -> String {
    lookup_manifest_ssh_user(Path::new("sima.yaml"), resource_name)
        .or_else(|| lookup_manifest_ssh_user(Path::new("sima.yaml"), hostname))
        .unwrap_or_else(ssh::default_ssh_username)
}

async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    active_ssh: &mut Option<ActiveSshView>,
    rt: &mut RuntimeState,
) -> Result<()> {
    while !app.should_quit {
        drain_bg_events(terminal, app, active_ssh, rt).await?;
        rt.sync_forwards(app);
        app.tick_spinner();

        if let Some(view) = active_ssh.as_mut() {
            view.pump_output();
            if view.session.is_closed() {
                if let Some(closed) = active_ssh.take() {
                    closed.session.disconnect().await;
                }
                app.status_banner = "SSH session closed".into();
                continue;
            }
            terminal.draw(|frame| render_active_session(frame, view))?;

            if event::poll(Duration::from_millis(25))? {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let detach = handle_ssh_key(view, key.code, key.modifiers).await;
                        if detach && let Some(v) = active_ssh.take() {
                            v.session.disconnect().await;
                            app.status_banner = "Detached from SSH session".into();
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        terminal.draw(|frame| ui::render(frame, app))?;

        if event::poll(Duration::from_millis(80))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            let action = handle_key(app, key.code, key.modifiers);
            execute_action(terminal, app, active_ssh, rt, action).await?;
        }
    }
    Ok(())
}

async fn drain_bg_events(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    active_ssh: &mut Option<ActiveSshView>,
    rt: &mut RuntimeState,
) -> Result<()> {
    while let Ok(ev) = rt.rx.try_recv() {
        match ev {
            BgEvent::LiveRefreshed { task_id, result } => {
                if !rt.is_current_task(task_id) {
                    continue;
                }
                rt.finish_task(app, task_id);
                match result {
                    Ok(state) => app.apply_live_state(state),
                    Err(err) => {
                        app.status_banner = format!("API error: {err}");
                        app.recompute_manifest_diff();
                    }
                }
            }
            BgEvent::OpCompleted {
                task_id,
                status,
                modal,
                refresh,
            } => {
                if !rt.is_current_task(task_id) {
                    continue;
                }
                rt.finish_task(app, task_id);
                if let Some(s) = status {
                    app.status_banner = s;
                }
                if let Some((title, body, copy_text)) = modal {
                    app.modal = Modal::Message {
                        title,
                        body,
                        copy_text,
                    };
                }
                if refresh {
                    spawn_refresh(rt, app);
                }
            }
            BgEvent::TunnelTokenFetched {
                task_id,
                tunnel_name,
                result,
            } => {
                if !rt.is_current_task(task_id) {
                    continue;
                }
                rt.finish_task(app, task_id);
                match result {
                    Ok(token) => match clipboard::copy(&token) {
                        Ok(method) => {
                            app.status_banner =
                                format!("Copied tunnel token for '{tunnel_name}' ({method})");
                        }
                        Err(e) => {
                            app.modal = Modal::Message {
                                title: format!("Tunnel Token: {tunnel_name}"),
                                body: format!("Clipboard unavailable ({e}):\n{token}"),
                                copy_text: Some(token),
                            };
                        }
                    },
                    Err(e) => {
                        app.modal = Modal::Message {
                            title: "Fetch Token Failed".into(),
                            body: e,
                            copy_text: None,
                        };
                    }
                }
            }
            BgEvent::RusshConnected {
                task_id,
                hostname,
                user,
                protected,
                policy,
                cols,
                rows,
                result,
            } => {
                if !rt.is_current_task(task_id) {
                    if let Ok(sess) = result {
                        sess.disconnect().await;
                    }
                    continue;
                }
                rt.finish_task(app, task_id);
                match result {
                    Ok(sess) => {
                        app.just_logged_in.remove(&hostname.to_ascii_lowercase());
                        *active_ssh = Some(ActiveSshView::new(sess, cols, rows));
                    }
                    Err(SimaError::HostKeyUnknown {
                        hostname,
                        algorithm,
                        fingerprint,
                    }) => {
                        app.modal = Modal::VerifyHostKey {
                            hostname,
                            user,
                            algorithm,
                            fingerprint,
                            protected,
                        };
                    }
                    Err(SimaError::SshAuthRequired { hostname, user }) => {
                        app.modal = Modal::SshAuthPrompt {
                            hostname,
                            user,
                            protected,
                            policy,
                            input: String::new(),
                        };
                    }
                    Err(SimaError::AccessLoginRequired { hostname: h }) => {
                        let key = h.to_ascii_lowercase();
                        if app.just_logged_in.remove(&key) {
                            app.modal = Modal::Message {
                                title: "Access Denied by Policy".into(),
                                body: SimaError::AccessPolicyDenied { hostname: h }.to_string(),
                                copy_text: None,
                            };
                        } else {
                            start_access_login_modal(
                                rt,
                                app,
                                h.clone(),
                                ResumeAfterLogin::ConnectRussh {
                                    hostname: h,
                                    user,
                                    protected,
                                    policy,
                                },
                            );
                        }
                    }
                    Err(e) => {
                        app.modal = Modal::Message {
                            title: "SSH Connection Failed".into(),
                            body: e.to_string(),
                            copy_text: None,
                        };
                    }
                }
            }
            BgEvent::ForwardStarted {
                task_id,
                resource_name,
                hostname,
                protocol,
                protected,
                result,
            } => {
                if !rt.is_current_task(task_id) {
                    if let Ok(fwd) = result {
                        fwd.close().await;
                    }
                    continue;
                }
                rt.finish_task(app, task_id);
                match result {
                    Ok(fwd) => {
                        app.just_logged_in.remove(&hostname.to_ascii_lowercase());
                        let local_port = fwd.local_port;
                        let proto_label = match protocol {
                            ForwardProtocol::Rdp => "RDP",
                            ForwardProtocol::Ssh => "SSH",
                            ForwardProtocol::Tcp => "TCP",
                        };
                        let id = rt.next_fwd_id;
                        rt.next_fwd_id += 1;
                        rt.bg_forwards.push(BgForward {
                            id,
                            resource_name: resource_name.clone(),
                            hostname,
                            protocol: proto_label,
                            local_port,
                            forwarder: fwd,
                        });
                        rt.sync_forwards(app);
                        let addr = format!("127.0.0.1:{local_port}");
                        let clip_note = match clipboard::copy(&addr) {
                            Ok(_) => " (copied to clipboard)",
                            Err(_) => "",
                        };
                        app.status_banner =
                            format!("Forwarding {resource_name} on {addr}{clip_note} · [f] stop");
                    }
                    Err(SimaError::AccessLoginRequired { hostname: h }) => {
                        let key = h.to_ascii_lowercase();
                        if app.just_logged_in.remove(&key) {
                            app.modal = Modal::Message {
                                title: "Access Denied by Policy".into(),
                                body: SimaError::AccessPolicyDenied { hostname: h }.to_string(),
                                copy_text: None,
                            };
                        } else {
                            start_access_login_modal(
                                rt,
                                app,
                                h.clone(),
                                ResumeAfterLogin::StartForward {
                                    resource_name,
                                    hostname: h,
                                    protocol,
                                    protected,
                                },
                            );
                        }
                    }
                    Err(e) => {
                        app.modal = Modal::Message {
                            title: "Forward Failed".into(),
                            body: e.to_string(),
                            copy_text: None,
                        };
                    }
                }
            }
            BgEvent::AccessLoginUrl { login_id, url } => {
                if rt
                    .login_task
                    .as_ref()
                    .is_some_and(|(active, _)| *active == login_id)
                    && let Modal::AccessLogin { url: slot, .. } = &mut app.modal
                {
                    *slot = Some(url);
                }
            }
            BgEvent::AccessLoginDone {
                login_id,
                hostname,
                resume,
                result,
            } => {
                if !rt
                    .login_task
                    .as_ref()
                    .is_some_and(|(active, _)| *active == login_id)
                {
                    continue;
                }
                rt.login_task = None;
                app.refresh_access_badge();
                if matches!(app.modal, Modal::AccessLogin { .. }) {
                    app.modal = Modal::None;
                }
                match result {
                    Ok(()) => {
                        app.just_logged_in.insert(hostname.to_ascii_lowercase());
                        app.status_banner =
                            format!("Cloudflare Access login succeeded for {hostname}");
                        match resume {
                            ResumeAfterLogin::None => {}
                            ResumeAfterLogin::ConnectRussh {
                                hostname,
                                user,
                                protected,
                                policy,
                            } => {
                                spawn_russh_connect(
                                    terminal, app, rt, hostname, user, protected, policy, None,
                                );
                            }
                            ResumeAfterLogin::StartForward {
                                resource_name,
                                hostname,
                                protocol,
                                protected,
                            } => {
                                spawn_bg_forward(
                                    app,
                                    rt,
                                    resource_name,
                                    hostname,
                                    protocol,
                                    protected,
                                );
                            }
                        }
                    }
                    Err(e) => {
                        app.modal = Modal::Message {
                            title: "Access Login Failed".into(),
                            body: e.to_string(),
                            copy_text: None,
                        };
                    }
                }
            }
        }
    }
    Ok(())
}

/// Handle input while an embedded `russh` + `vt100` session is focused.
/// Returns `true` to disconnect and return to the main TUI.
async fn handle_ssh_key(view: &mut ActiveSshView, code: KeyCode, modifiers: KeyModifiers) -> bool {
    if let Some(prompt) = &mut view.add_forward {
        match code {
            KeyCode::Esc => view.add_forward = None,
            KeyCode::Backspace => {
                prompt.input.pop();
            }
            KeyCode::Char(c) => prompt.input.push(c),
            KeyCode::Enter => {
                let spec = prompt.input.trim().to_string();
                let is_remote = prompt.is_remote;
                view.add_forward = None;
                match ssh::parse_forward_rule(&spec) {
                    Ok(rule) => {
                        let res = if is_remote {
                            view.session.add_remote_forward(rule).await
                        } else {
                            view.session.add_local_forward(rule).await
                        };
                        view.last_notice = Some(match res {
                            Ok(id) => format!("Started live forward #{id} ({spec})"),
                            Err(e) => format!("Forward error: {e}"),
                        });
                    }
                    Err(e) => view.last_notice = Some(e.to_string()),
                }
            }
            _ => {}
        }
        return false;
    }

    if view.prefix_armed {
        view.prefix_armed = false;
        match code {
            KeyCode::Char('s') => view.sidebar_visible = !view.sidebar_visible,
            KeyCode::Char('f') => {
                view.add_forward = Some(AddForwardPrompt {
                    is_remote: false,
                    input: String::new(),
                });
            }
            KeyCode::Char('r') => {
                view.add_forward = Some(AddForwardPrompt {
                    is_remote: true,
                    input: String::new(),
                });
            }
            KeyCode::Char('x') => {
                let forwards = view.session.forwards();
                if let Some(fwd) = forwards.get(view.selected_fwd) {
                    let _ = view.session.remove_forward(fwd.id).await;
                    view.last_notice = Some(format!("Closed forward #{}", fwd.id));
                }
            }
            KeyCode::Char('d') => return true,
            KeyCode::Char(']') => view.session.send_bytes(vec![0x1d]),
            _ => {}
        }
        return false;
    }

    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char(']') {
        view.prefix_armed = true;
        return false;
    }

    if let Some(bytes) = key_to_vt_bytes(code, modifiers) {
        view.session.send_bytes(bytes);
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn spawn_russh_connect(
    terminal: &Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    rt: &mut RuntimeState,
    hostname: String,
    user: String,
    protected: bool,
    policy: HostKeyPolicy,
    secret: Option<String>,
) {
    let size = terminal.size().unwrap_or_default();
    let cols = (size.width * 7 / 10).saturating_sub(2).max(20);
    let rows = size.height.saturating_sub(6).max(5);
    let svc_tok = service_token_from_profile(&app.profile);
    let label = format!("Connecting SSH {user}@{hostname}...");
    rt.spawn_busy(app, label, move |task_id, tx| {
        tokio::spawn(async move {
            let params = RusshConnectParams {
                hostname: hostname.clone(),
                user: user.clone(),
                password: secret.clone(),
                key_passphrase: secret,
                cols,
                rows,
                host_key_policy: policy,
                service_token: svc_tok,
                check_access: protected,
            };
            let result = RusshSession::connect(params).await;
            let _ = tx.send(BgEvent::RusshConnected {
                task_id,
                hostname,
                user,
                protected,
                policy,
                cols,
                rows,
                result,
            });
        })
    });
}

fn spawn_bg_forward(
    app: &mut App,
    rt: &mut RuntimeState,
    resource_name: String,
    hostname: String,
    protocol: ForwardProtocol,
    protected: bool,
) {
    let svc_tok = service_token_from_profile(&app.profile);
    let label = format!("Starting local forward for {resource_name}...");
    rt.spawn_busy(app, label, move |task_id, tx| {
        tokio::spawn(async move {
            let result =
                Forwarder::start(protocol, &hostname, 0, svc_tok.as_ref(), protected).await;
            let _ = tx.send(BgEvent::ForwardStarted {
                task_id,
                resource_name,
                hostname,
                protocol,
                protected,
                result,
            });
        })
    });
}

async fn execute_action(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    _active_ssh: &mut Option<ActiveSshView>,
    rt: &mut RuntimeState,
    action: PendingAction,
) -> Result<()> {
    match action {
        PendingAction::None => {}
        PendingAction::CancelBusy => {
            rt.cancel_busy(app);
        }
        PendingAction::Refresh => {
            spawn_refresh(rt, app);
        }
        PendingAction::CopyText { label, text } => match clipboard::copy(&text) {
            Ok(method) => {
                app.status_banner = format!("Copied {label} ({method})");
            }
            Err(e) => {
                app.status_banner = format!("Clipboard unavailable: {e}");
            }
        },
        PendingAction::OpenBrowser(url) => {
            if let Err(e) = cfaccess::open_browser(&url) {
                app.status_banner = format!("Failed to open browser: {e}");
            } else {
                app.status_banner = "Opened browser for Cloudflare Access login".into();
            }
        }
        PendingAction::CopySelected => {
            if app.tab == Tab::Resources
                && let Some(row) = app.selected_row()
            {
                let (label, text) = if let Some(fwd) = rt
                    .bg_forwards
                    .iter()
                    .find(|f| f.hostname.eq_ignore_ascii_case(&row.id))
                {
                    (
                        format!("forward 127.0.0.1:{}", fwd.local_port),
                        format!("127.0.0.1:{}", fwd.local_port),
                    )
                } else {
                    (format!("hostname {}", row.id), row.id.clone())
                };
                match clipboard::copy(&text) {
                    Ok(method) => app.status_banner = format!("Copied {label} ({method})"),
                    Err(e) => app.status_banner = format!("Clipboard unavailable: {e}"),
                }
            }
        }
        PendingAction::CopyTunnelToken => {
            if app.tab == Tab::Tunnels
                && let Some(row) = app.selected_row()
            {
                let Ok(cf) = build_cf_client(&app.profile) else {
                    app.status_banner = "Configure Cloudflare credentials first".into();
                    return Ok(());
                };
                let tunnel_id = row.id.clone();
                let tunnel_name = row.name.clone();
                rt.spawn_busy(
                    app,
                    format!("Fetching token for '{tunnel_name}'..."),
                    move |task_id, tx| {
                        tokio::spawn(async move {
                            let result = cf
                                .get_tunnel_token(&tunnel_id)
                                .await
                                .map_err(|e| e.to_string());
                            let _ = tx.send(BgEvent::TunnelTokenFetched {
                                task_id,
                                tunnel_name,
                                result,
                            });
                        })
                    },
                );
            }
        }
        PendingAction::SwitchProfile(name) => {
            match AppConfig::default_path().and_then(|p| {
                let mut cfg = AppConfig::load(&p)?;
                if !cfg.profiles.contains_key(&name) {
                    return Err(SimaError::Config(format!("profile '{name}' not found")));
                }
                cfg.active_profile = name.clone();
                cfg.save(&p)?;
                Ok(cfg.resolve_profile(Some(&name)))
            }) {
                Ok(resolved) => {
                    app.profile = resolved;
                    app.just_logged_in.clear();
                    app.refresh_access_badge();
                    app.status_banner = format!("Switched to profile '{}'", app.profile.name);
                    spawn_refresh(rt, app);
                }
                Err(e) => {
                    app.modal = Modal::Message {
                        title: "Profile Switch Failed".into(),
                        body: e.to_string(),
                        copy_text: None,
                    };
                }
            }
        }
        PendingAction::SubmitNewResource(form) => {
            if form.name.trim().is_empty() || form.tunnel.trim().is_empty() {
                app.modal = Modal::Message {
                    title: "Validation Error".into(),
                    body: "Resource name and tunnel are required.".into(),
                    copy_text: None,
                };
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                app.modal = Modal::Message {
                    title: "Not Configured".into(),
                    body: "Configure Cloudflare credentials first (`sima init` or `SIMA_CF_API_TOKEN`).".into(),
                    copy_text: None,
                };
                return Ok(());
            };
            let hostname =
                if form.hostname.trim().is_empty() || form.hostname.trim().starts_with('.') {
                    format!("{}.{}", form.name.trim(), app.profile.config.base_domain)
                } else {
                    form.hostname.trim().to_string()
                };
            let policies: Vec<String> = form
                .policies
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let req = AddResourceRequest {
                name: form.name.trim().to_string(),
                tunnel: form.tunnel.trim().to_string(),
                service: form.service.trim().to_string(),
                hostname,
                zone_id: app.profile.config.zone_id.clone(),
                base_domain: app.profile.config.base_domain.clone(),
                access: form.access_enabled,
                policies,
                browser_terminal: false,
            };
            let label = format!("Publishing resource '{}'...", req.name);
            rt.spawn_busy(app, label, move |task_id, tx| {
                tokio::spawn(async move {
                    let ev = match ops::add_resource(&cf, &req).await {
                        Ok(out) => BgEvent::OpCompleted {
                            task_id,
                            status: Some(format!("Published '{}'", out.name)),
                            modal: Some((
                                "Resource Created".into(),
                                format!(
                                    "Published '{}' at {} on tunnel '{}'\nAccess: {}",
                                    out.name,
                                    out.hostname,
                                    out.tunnel_name,
                                    out.access_app_id
                                        .as_deref()
                                        .unwrap_or("Public (opt-in --access not enabled)")
                                ),
                                Some(out.hostname),
                            )),
                            refresh: true,
                        },
                        Err(e) => BgEvent::OpCompleted {
                            task_id,
                            status: None,
                            modal: Some(("Create Failed".into(), e.to_string(), None)),
                            refresh: false,
                        },
                    };
                    let _ = tx.send(ev);
                })
            });
        }
        PendingAction::SubmitProtectResource(form) => {
            let policies = form.chosen_policies();
            if policies.is_empty() {
                app.modal = Modal::Message {
                    title: "Policy Required".into(),
                    body:
                        "Select at least one reusable Access policy (or create one on Tab 4 first)."
                            .into(),
                    copy_text: None,
                };
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let base_domain = app.profile.config.base_domain.clone();
            let res_name = form.resource_name.clone();
            let browser_terminal = form.browser_terminal;
            rt.spawn_busy(
                app,
                format!("Protecting '{res_name}' with Cloudflare Access..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let ev = match protect_resource(
                            &cf,
                            &base_domain,
                            &res_name,
                            &policies,
                            browser_terminal,
                        )
                        .await
                        {
                            Ok(app_obj) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(format!(
                                    "Protected '{}' (Access app {})",
                                    res_name, app_obj.id
                                )),
                                modal: None,
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Protect Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::SubmitCreateTunnel(name) => {
            let trimmed = name.trim().to_string();
            if trimmed.is_empty() {
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                app.modal = Modal::Message {
                    title: "Not Configured".into(),
                    body: "Configure Cloudflare credentials first (`sima init`).".into(),
                    copy_text: None,
                };
                return Ok(());
            };
            rt.spawn_busy(
                app,
                format!("Creating tunnel '{trimmed}'..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let ev = match cf.create_tunnel(&trimmed).await {
                            Ok(created) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(format!("Created tunnel '{}'", created.name)),
                                modal: Some((
                                    "Tunnel Created".into(),
                                    format!(
                                        "Created tunnel '{}' ({}).\nPress [b] for bootstrap snippets or [t] to copy token.",
                                        created.name, created.id
                                    ),
                                    created.token,
                                )),
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Create Tunnel Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::SubmitAddCidrRoute(form) => {
            if form.cidr.trim().is_empty() || form.tunnel.trim().is_empty() {
                app.modal = Modal::Message {
                    title: "Validation Error".into(),
                    body: "CIDR and tunnel are required.".into(),
                    copy_text: None,
                };
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let cidr = form.cidr.trim().to_string();
            let tunnel = form.tunnel.trim().to_string();
            let vnet = form.vnet.trim().to_string();
            let comment = form.comment.trim().to_string();
            rt.spawn_busy(
                app,
                format!("Creating CIDR route {cidr}..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let res: Result<String> = async {
                            let t = cf.find_tunnel(&tunnel).await?.ok_or_else(|| {
                                SimaError::Tunnel(format!("tunnel '{tunnel}' not found"))
                            })?;
                            let vnet_id = if vnet.is_empty() {
                                None
                            } else {
                                let vnets = cf.list_virtual_networks().await?;
                                let v = vnets
                                    .into_iter()
                                    .find(|v| v.id == vnet || v.name.eq_ignore_ascii_case(&vnet))
                                    .ok_or_else(|| {
                                        SimaError::Config(format!(
                                            "virtual network '{vnet}' not found"
                                        ))
                                    })?;
                                Some(v.id)
                            };
                            let created = cf
                                .create_cidr_route(
                                    &cidr,
                                    &t.id,
                                    vnet_id.as_deref(),
                                    (!comment.is_empty()).then_some(comment.as_str()),
                                )
                                .await?;
                            Ok(format!("Added CIDR {} via '{}'", created.network, t.name))
                        }
                        .await;
                        let ev = match res {
                            Ok(msg) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(msg),
                                modal: None,
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Add CIDR Route Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::SubmitCreateVnet(form) => {
            let name = form.name.trim().to_string();
            if name.is_empty() {
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let comment = form.comment.trim().to_string();
            rt.spawn_busy(
                app,
                format!("Creating Virtual Network '{name}'..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let ev = match cf
                            .create_virtual_network(
                                &name,
                                (!comment.is_empty()).then_some(comment.as_str()),
                            )
                            .await
                        {
                            Ok(created) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(format!(
                                    "Created VNet '{}' ({})",
                                    created.name, created.id
                                )),
                                modal: None,
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Create VNet Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::SubmitCreatePolicy(form) => {
            let name = form.name.trim().to_string();
            if name.is_empty() {
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let decision = form.decision().to_string();
            let val = form.rule_value.trim().to_string();
            let include = if val.is_empty() {
                vec![serde_json::json!({ "everyone": {} })]
            } else if decision == "non_identity" {
                vec![serde_json::json!({ "service_token": { "token_id": val } })]
            } else if val.contains('@') {
                vec![serde_json::json!({ "email": { "email": val } })]
            } else {
                vec![serde_json::json!({ "email_domain": { "domain": val } })]
            };
            rt.spawn_busy(
                app,
                format!("Creating Access policy '{name}'..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let ev = match cf
                            .create_access_policy(&name, &decision, include, vec![], vec![])
                            .await
                        {
                            Ok(created) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(format!(
                                    "Created policy '{}' ({})",
                                    created.name, created.decision
                                )),
                                modal: None,
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Create Policy Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::SubmitCreateServiceToken(form) => {
            let name = form.name.trim().to_string();
            if name.is_empty() {
                return Ok(());
            }
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let duration = if form.duration.trim().is_empty() {
                "8760h".to_string()
            } else {
                form.duration.trim().to_string()
            };
            rt.spawn_busy(
                app,
                format!("Creating Service Token '{name}'..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let ev = match cf.create_service_token(&name, &duration).await {
                            Ok(tok) => {
                                let creds = match &tok.client_secret {
                                    Some(sec) => format!(
                                        "CF_SERVICE_TOKEN_ID={}\nCF_SERVICE_TOKEN_SECRET={sec}",
                                        tok.client_id
                                    ),
                                    None => format!("CF_SERVICE_TOKEN_ID={}", tok.client_id),
                                };
                                BgEvent::OpCompleted {
                                    task_id,
                                    status: Some(format!("Created Service Token '{}'", tok.name)),
                                    modal: Some((
                                        "Service Token Created (Shown Once)".into(),
                                        format!(
                                            "Save these credentials now (Cloudflare will not display the secret again):\n\n{creds}"
                                        ),
                                        Some(creds),
                                    )),
                                    refresh: true,
                                }
                            }
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some((
                                    "Create Service Token Failed".into(),
                                    e.to_string(),
                                    None,
                                )),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::RefreshSelectedServiceToken => {
            if app.tab == Tab::Access
                && let Some(row) = app.selected_row()
                && row.exposure == "Service"
            {
                let Ok(cf) = build_cf_client(&app.profile) else {
                    return Ok(());
                };
                let token_id = row.id.clone();
                let token_name = row.name.clone();
                rt.spawn_busy(
                    app,
                    format!("Refreshing Service Token '{token_name}'..."),
                    move |task_id, tx| {
                        tokio::spawn(async move {
                            let ev = match cf.refresh_service_token(&token_id).await {
                                Ok(refreshed) => BgEvent::OpCompleted {
                                    task_id,
                                    status: Some(format!(
                                        "Refreshed '{}' (expires {})",
                                        refreshed.name,
                                        refreshed.expires_at.as_deref().unwrap_or("-")
                                    )),
                                    modal: None,
                                    refresh: true,
                                },
                                Err(e) => BgEvent::OpCompleted {
                                    task_id,
                                    status: None,
                                    modal: Some((
                                        "Refresh Service Token Failed".into(),
                                        e.to_string(),
                                        None,
                                    )),
                                    refresh: false,
                                },
                            };
                            let _ = tx.send(ev);
                        })
                    },
                );
            }
        }
        PendingAction::ConfirmDelete { kind, target } => {
            let Ok(cf) = build_cf_client(&app.profile) else {
                return Ok(());
            };
            let zone_id = app.profile.config.zone_id.clone();
            let base_domain = app.profile.config.base_domain.clone();
            rt.spawn_busy(
                app,
                format!("Deleting {kind} '{target}'..."),
                move |task_id, tx| {
                    tokio::spawn(async move {
                        let res: Result<()> = match kind.as_str() {
                            "resource" => {
                                remove_resource(&cf, &zone_id, &base_domain, &target, false)
                                    .await
                                    .map(|_| ())
                            }
                            "tunnel" => cf.delete_tunnel(&target, true).await,
                            "cidr_route" => cf.delete_cidr_route(&target).await,
                            "vnet" => cf.delete_virtual_network(&target).await,
                            "policy" => cf.delete_access_policy(&target).await,
                            "service_token" => cf.delete_service_token(&target).await,
                            _ => Ok(()),
                        };
                        let ev = match res {
                            Ok(()) => BgEvent::OpCompleted {
                                task_id,
                                status: Some(format!("Deleted {kind} '{target}'")),
                                modal: None,
                                refresh: true,
                            },
                            Err(e) => BgEvent::OpCompleted {
                                task_id,
                                status: None,
                                modal: Some(("Delete Failed".into(), e.to_string(), None)),
                                refresh: false,
                            },
                        };
                        let _ = tx.send(ev);
                    })
                },
            );
        }
        PendingAction::ToggleAccessSelected => {
            if app.tab == Tab::Resources
                && let Some(row) = app.selected_row()
                && let Some(res) = app
                    .live
                    .resources
                    .iter()
                    .find(|r| r.hostname == row.id)
                    .cloned()
            {
                if res.is_protected() {
                    let Ok(cf) = build_cf_client(&app.profile) else {
                        return Ok(());
                    };
                    let base_domain = app.profile.config.base_domain.clone();
                    let name = res.name.clone();
                    rt.spawn_busy(
                        app,
                        format!("Removing Access protection from '{name}'..."),
                        move |task_id, tx| {
                            tokio::spawn(async move {
                                let ev = match unprotect_resource(&cf, &base_domain, &name).await {
                                    Ok(_) => BgEvent::OpCompleted {
                                        task_id,
                                        status: Some(format!(
                                            "Removed Access protection from '{name}' (now Public)"
                                        )),
                                        modal: None,
                                        refresh: true,
                                    },
                                    Err(e) => BgEvent::OpCompleted {
                                        task_id,
                                        status: None,
                                        modal: Some((
                                            "Unprotect Failed".into(),
                                            e.to_string(),
                                            None,
                                        )),
                                        refresh: false,
                                    },
                                };
                                let _ = tx.send(ev);
                            })
                        },
                    );
                } else {
                    let available = app
                        .live
                        .access_policies
                        .iter()
                        .map(|p| p.name.clone())
                        .collect();
                    app.modal = Modal::ProtectResource(ProtectResourceForm::new(
                        res.name,
                        res.hostname,
                        available,
                    ));
                }
            }
        }
        PendingAction::ConnectRussh {
            hostname,
            user,
            protected,
            policy,
            secret,
        } => {
            spawn_russh_connect(terminal, app, rt, hostname, user, protected, policy, secret);
        }
        PendingAction::ToggleForwardSelected => {
            if app.tab != Tab::Resources {
                return Ok(());
            }
            let Some(row) = app.selected_row() else {
                return Ok(());
            };
            if let Some(pos) = rt
                .bg_forwards
                .iter()
                .position(|f| f.hostname.eq_ignore_ascii_case(&row.id))
            {
                let stopped = rt.bg_forwards.remove(pos);
                stopped.forwarder.close().await;
                rt.sync_forwards(app);
                app.status_banner = format!("Stopped local forward for {}", stopped.resource_name);
                return Ok(());
            }
            let Some(res) = app
                .live
                .resources
                .iter()
                .find(|r| r.hostname == row.id)
                .cloned()
            else {
                return Ok(());
            };
            let proto = match res.protocol {
                Protocol::Rdp => ForwardProtocol::Rdp,
                Protocol::Ssh => ForwardProtocol::Ssh,
                _ => ForwardProtocol::Tcp,
            };
            spawn_bg_forward(
                app,
                rt,
                res.name.clone(),
                res.hostname.clone(),
                proto,
                res.is_protected(),
            );
        }
        PendingAction::StopAllForwards => {
            let count = rt.bg_forwards.len();
            for fwd in rt.bg_forwards.drain(..) {
                fwd.forwarder.close().await;
            }
            rt.sync_forwards(app);
            if count > 0 {
                app.status_banner = format!("Stopped {count} background local forward(s)");
            }
        }
        PendingAction::ConnectSelected { raw_openssh } => {
            if app.tab != Tab::Resources {
                return Ok(());
            }
            let Some(row) = app.selected_row() else {
                return Ok(());
            };
            let Some(res) = app
                .live
                .resources
                .iter()
                .find(|r| r.hostname == row.id)
                .cloned()
            else {
                return Ok(());
            };

            match res.protocol {
                Protocol::Ssh if !raw_openssh => {
                    let user = resolve_tui_ssh_user(&res.name, &res.hostname);
                    spawn_russh_connect(
                        terminal,
                        app,
                        rt,
                        res.hostname.clone(),
                        user,
                        res.is_protected(),
                        HostKeyPolicy::Strict,
                        None,
                    );
                }
                Protocol::Ssh => {
                    // Raw OpenSSH handoff suspends Ratatui cleanly and restores on exit.
                    let user =
                        lookup_manifest_ssh_user(Path::new("sima.yaml"), &res.name).or_else(|| {
                            lookup_manifest_ssh_user(Path::new("sima.yaml"), &res.hostname)
                        });
                    let _ = disable_raw_mode();
                    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
                    let _ = terminal.show_cursor();

                    let svc_tok = service_token_from_profile(&app.profile);
                    let outcome = ssh::run_openssh_proxy(
                        &res.hostname,
                        user.as_deref(),
                        &[],
                        &[],
                        &[],
                        svc_tok.as_ref(),
                    )
                    .await;

                    let _ = enable_raw_mode();
                    let _ = execute!(terminal.backend_mut(), EnterAlternateScreen);
                    terminal.clear()?;

                    if let Err(e) = outcome {
                        app.modal = Modal::Message {
                            title: "OpenSSH Error".into(),
                            body: e.to_string(),
                            copy_text: None,
                        };
                    }
                }
                Protocol::Tcp | Protocol::Rdp => {
                    // Start (or focus/copy existing) background local forward right inside TUI!
                    if let Some(existing) = rt
                        .bg_forwards
                        .iter()
                        .find(|f| f.hostname.eq_ignore_ascii_case(&res.hostname))
                    {
                        let addr = format!("127.0.0.1:{}", existing.local_port);
                        let _ = clipboard::copy(&addr);
                        app.status_banner = format!(
                            "Already forwarding {} on {addr} (copied · press [f] to stop)",
                            res.name
                        );
                    } else {
                        let proto = if res.protocol == Protocol::Rdp {
                            ForwardProtocol::Rdp
                        } else {
                            ForwardProtocol::Tcp
                        };
                        spawn_bg_forward(
                            app,
                            rt,
                            res.name.clone(),
                            res.hostname.clone(),
                            proto,
                            res.is_protected(),
                        );
                    }
                }
                Protocol::Http | Protocol::Https => {
                    let url = format!("https://{}", res.hostname);
                    match cfaccess::open_browser(&url) {
                        Ok(()) => app.status_banner = format!("Opened {url} in browser"),
                        Err(e) => {
                            app.modal = Modal::Message {
                                title: "Open Browser Failed".into(),
                                body: e.to_string(),
                                copy_text: Some(url),
                            };
                        }
                    }
                }
                _ => {
                    app.status_banner =
                        format!("Press [f] to open a local TCP forward for {}", res.name);
                }
            }
        }
        PendingAction::ExportManifest => {
            let manifest = export_manifest(
                &app.profile.name,
                &app.profile.config.base_domain,
                &app.live,
            );
            match manifest.save(Path::new("sima.yaml")) {
                Ok(()) => {
                    app.recompute_manifest_diff();
                    app.modal = Modal::Message {
                        title: "Exported sima.yaml".into(),
                        body: "Saved live Cloudflare state to sima.yaml.".into(),
                        copy_text: None,
                    };
                }
                Err(e) => {
                    app.modal = Modal::Message {
                        title: "Export Failed".into(),
                        body: e.to_string(),
                        copy_text: None,
                    };
                }
            }
        }
        PendingAction::ApplyManifest => {
            let path = Path::new("sima.yaml");
            match (build_cf_client(&app.profile), Manifest::load(path)) {
                (Ok(cf), Ok(desired)) => {
                    let zone_id = app.profile.config.zone_id.clone();
                    let prune = app.prune_manifest;
                    rt.spawn_busy(
                        app,
                        format!("Applying sima.yaml (prune={prune})..."),
                        move |task_id, tx| {
                            tokio::spawn(async move {
                                let ev = match apply_manifest(&cf, &zone_id, &desired, false, prune)
                                    .await
                                {
                                    Ok(report) => {
                                        let mut body = format!(
                                            "Applied {} of {} planned change(s) ({} failure(s)).",
                                            report.applied.len(),
                                            report.planned.len(),
                                            report.failures.len()
                                        );
                                        for f in &report.failures {
                                            body.push_str(&format!(
                                                "\nFAIL {} {}: {}",
                                                f.kind, f.target, f.error
                                            ));
                                        }
                                        BgEvent::OpCompleted {
                                            task_id,
                                            status: Some(format!(
                                                "Applied {} change(s)",
                                                report.applied.len()
                                            )),
                                            modal: Some(("Apply sima.yaml".into(), body, None)),
                                            refresh: true,
                                        }
                                    }
                                    Err(e) => BgEvent::OpCompleted {
                                        task_id,
                                        status: None,
                                        modal: Some(("Apply Failed".into(), e.to_string(), None)),
                                        refresh: false,
                                    },
                                };
                                let _ = tx.send(ev);
                            })
                        },
                    );
                }
                (Err(e), _) | (_, Err(e)) => {
                    app.modal = Modal::Message {
                        title: "Apply Error".into(),
                        body: e.to_string(),
                        copy_text: None,
                    };
                }
            }
        }
        PendingAction::StartAccessLogin { hostname, resume } => {
            start_access_login_modal(rt, app, hostname, resume);
        }
        PendingAction::CancelAccessLogin => {
            rt.cancel_login();
            app.modal = Modal::None;
            app.status_banner = "Cancelled Cloudflare Access login".into();
        }
        PendingAction::AccessLogout => {
            if let Some(dir) = cfaccess::default_store_dir() {
                match cfaccess::clear_cached_tokens(&dir, None) {
                    Ok(n) => {
                        app.just_logged_in.clear();
                        app.refresh_access_badge();
                        app.status_banner = format!("Cleared {n} cached Access token(s)");
                    }
                    Err(e) => {
                        app.modal = Modal::Message {
                            title: "Logout Failed".into(),
                            body: e.to_string(),
                            copy_text: None,
                        };
                    }
                }
            }
        }
    }
    Ok(())
}

fn open_profile_switcher(app: &mut App) {
    let profiles: Vec<String> = AppConfig::default_path()
        .and_then(|p| AppConfig::load(&p))
        .map(|cfg| cfg.profiles.keys().cloned().collect())
        .unwrap_or_default();
    let selected = profiles
        .iter()
        .position(|p| p == &app.profile.name)
        .unwrap_or(0);
    app.modal = Modal::ProfileSwitch { profiles, selected };
}

fn first_access_target(app: &App) -> Option<String> {
    app.live
        .resources
        .iter()
        .find(|r| r.is_protected())
        .map(|r| r.hostname.clone())
        .or_else(|| {
            (!app.profile.config.base_domain.is_empty())
                .then(|| app.profile.config.base_domain.clone())
        })
}

fn handle_key(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> PendingAction {
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
        app.should_quit = true;
        return PendingAction::None;
    }
    if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('p') {
        app.modal = if matches!(app.modal, Modal::CommandPalette) {
            Modal::None
        } else {
            Modal::CommandPalette
        };
        return PendingAction::None;
    }

    if app.filtering {
        match code {
            KeyCode::Esc | KeyCode::Enter => app.filtering = false,
            KeyCode::Backspace => {
                app.filter.pop();
                app.clamp_selection();
            }
            KeyCode::Char(c) => {
                app.filter.push(c);
                app.clamp_selection();
            }
            _ => {}
        }
        return PendingAction::None;
    }

    match &mut app.modal {
        Modal::None => {}
        Modal::Message { copy_text, .. } => {
            if code == KeyCode::Char('c')
                && let Some(text) = copy_text.clone()
            {
                return PendingAction::CopyText {
                    label: "value".into(),
                    text,
                };
            }
            if matches!(code, KeyCode::Esc | KeyCode::Enter) {
                app.modal = Modal::None;
            }
            return PendingAction::None;
        }
        Modal::Help => {
            if matches!(code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?')) {
                app.modal = Modal::None;
            }
            return PendingAction::None;
        }
        Modal::AccessLogin { url, .. } => {
            match code {
                KeyCode::Esc => return PendingAction::CancelAccessLogin,
                KeyCode::Char('o') | KeyCode::Char('O') => {
                    if let Some(u) = url.clone() {
                        return PendingAction::OpenBrowser(u);
                    }
                }
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    if let Some(u) = url.clone() {
                        return PendingAction::CopyText {
                            label: "Access login URL".into(),
                            text: u,
                        };
                    }
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::VerifyHostKey {
            hostname,
            user,
            protected,
            ..
        } => {
            match code {
                KeyCode::Char('s') | KeyCode::Char('S') => {
                    let h = hostname.clone();
                    let u = user.clone();
                    let p = *protected;
                    app.modal = Modal::None;
                    return PendingAction::ConnectRussh {
                        hostname: h,
                        user: u,
                        protected: p,
                        policy: HostKeyPolicy::TrustAndSave,
                        secret: None,
                    };
                }
                KeyCode::Char('o') | KeyCode::Char('O') => {
                    let h = hostname.clone();
                    let u = user.clone();
                    let p = *protected;
                    app.modal = Modal::None;
                    return PendingAction::ConnectRussh {
                        hostname: h,
                        user: u,
                        protected: p,
                        policy: HostKeyPolicy::TrustOnce,
                        secret: None,
                    };
                }
                KeyCode::Esc => app.modal = Modal::None,
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::SshAuthPrompt {
            hostname,
            user,
            protected,
            policy,
            input,
        } => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => input.push(c),
                KeyCode::Enter => {
                    let h = hostname.clone();
                    let u = user.clone();
                    let p = *protected;
                    let pol = *policy;
                    let sec = input.clone();
                    app.modal = Modal::None;
                    return PendingAction::ConnectRussh {
                        hostname: h,
                        user: u,
                        protected: p,
                        policy: pol,
                        secret: Some(sec),
                    };
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::ProfileSwitch { profiles, selected } => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Down | KeyCode::Char('j') if !profiles.is_empty() => {
                    *selected = (*selected + 1) % profiles.len();
                }
                KeyCode::Up | KeyCode::Char('k') if !profiles.is_empty() => {
                    *selected = if *selected == 0 {
                        profiles.len() - 1
                    } else {
                        *selected - 1
                    };
                }
                KeyCode::Enter => {
                    if let Some(chosen) = profiles.get(*selected).cloned() {
                        app.modal = Modal::None;
                        return PendingAction::SwitchProfile(chosen);
                    }
                    app.modal = Modal::None;
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::ProtectResource(form) => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Down | KeyCode::Char('j') if !form.available_policies.is_empty() => {
                    form.cursor = (form.cursor + 1) % form.available_policies.len();
                }
                KeyCode::Up | KeyCode::Char('k') if !form.available_policies.is_empty() => {
                    form.cursor = if form.cursor == 0 {
                        form.available_policies.len() - 1
                    } else {
                        form.cursor - 1
                    };
                }
                KeyCode::Char(' ') if !form.available_policies.is_empty() => {
                    form.toggle_current();
                }
                KeyCode::Char('b') if !form.available_policies.is_empty() => {
                    form.browser_terminal = !form.browser_terminal;
                }
                KeyCode::Backspace if form.available_policies.is_empty() => {
                    form.manual_policy.pop();
                }
                KeyCode::Char(c) if form.available_policies.is_empty() => {
                    form.manual_policy.push(c);
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitProtectResource(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::AddCidrRoute(form) => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down => form.focus = (form.focus + 1) % 4,
                KeyCode::BackTab | KeyCode::Up => {
                    form.focus = if form.focus == 0 { 3 } else { form.focus - 1 };
                }
                KeyCode::Backspace => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.push(c);
                    }
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitAddCidrRoute(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::CreateVnet(form) => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down | KeyCode::BackTab | KeyCode::Up => {
                    form.focus = (form.focus + 1) % 2;
                }
                KeyCode::Backspace => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.push(c);
                    }
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitCreateVnet(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::CreatePolicy(form) => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down => form.focus = (form.focus + 1) % 3,
                KeyCode::BackTab | KeyCode::Up => {
                    form.focus = if form.focus == 0 { 2 } else { form.focus - 1 };
                }
                KeyCode::Char(' ') if form.focus == 1 => form.cycle_decision(),
                KeyCode::Backspace => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.push(c);
                    }
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitCreatePolicy(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::CreateServiceToken(form) => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down | KeyCode::BackTab | KeyCode::Up => {
                    form.focus = (form.focus + 1) % 2;
                }
                KeyCode::Backspace => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.push(c);
                    }
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitCreateServiceToken(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::CommandPalette => match code {
            KeyCode::Esc => {
                app.modal = Modal::None;
                return PendingAction::None;
            }
            KeyCode::Char('r') => {
                app.modal = Modal::None;
                return PendingAction::Refresh;
            }
            KeyCode::Char('p') => {
                open_profile_switcher(app);
                return PendingAction::None;
            }
            KeyCode::Char('e') => {
                app.modal = Modal::None;
                return PendingAction::ExportManifest;
            }
            KeyCode::Char('L') => {
                app.modal = Modal::None;
                if let Some(hostname) = first_access_target(app) {
                    return PendingAction::StartAccessLogin {
                        hostname,
                        resume: ResumeAfterLogin::None,
                    };
                }
                app.modal = Modal::Message {
                    title: "Access Login".into(),
                    body: "No Access-protected resource or base_domain configured.".into(),
                    copy_text: None,
                };
                return PendingAction::None;
            }
            KeyCode::Char('X') => {
                app.modal = Modal::None;
                return PendingAction::AccessLogout;
            }
            KeyCode::Char('c') => {
                app.modal = Modal::CreateTunnel {
                    name: String::new(),
                };
                return PendingAction::None;
            }
            KeyCode::Char('v') => {
                app.modal = Modal::CreateVnet(CreateVnetForm::new());
                return PendingAction::None;
            }
            KeyCode::Char('s') => {
                app.modal = Modal::CreateServiceToken(CreateServiceTokenForm::new());
                return PendingAction::None;
            }
            KeyCode::Char('n') => {
                let default_tunnel = app
                    .live
                    .tunnels
                    .first()
                    .map(|t| t.name.clone())
                    .unwrap_or_default();
                app.modal = Modal::NewResource(NewResourceForm::new(
                    default_tunnel,
                    &app.profile.config.base_domain,
                ));
                return PendingAction::None;
            }
            _ => return PendingAction::None,
        },
        Modal::Bootstrap { tunnel, format } => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Char('1') => *format = BootstrapFormat::Systemd,
                KeyCode::Char('2') => *format = BootstrapFormat::Docker,
                KeyCode::Char('3') => *format = BootstrapFormat::Compose,
                KeyCode::Char('4') => *format = BootstrapFormat::Sh,
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    let snippet = bootstrap::render_snippet(tunnel, *format);
                    let label = format!("bootstrap snippet ({format:?})");
                    return PendingAction::CopyText {
                        label,
                        text: snippet,
                    };
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::CreateTunnel { name } => {
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Backspace => {
                    name.pop();
                }
                KeyCode::Char(c) => name.push(c),
                KeyCode::Enter => {
                    let n = name.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitCreateTunnel(n);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::NewResource(form) => {
            let max_focus = if form.access_enabled { 5 } else { 4 };
            match code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Tab | KeyCode::Down => {
                    form.focus = (form.focus + 1) % (max_focus + 1);
                }
                KeyCode::BackTab | KeyCode::Up => {
                    form.focus = if form.focus == 0 {
                        max_focus
                    } else {
                        form.focus - 1
                    };
                }
                KeyCode::Char(' ') if form.focus == 4 => {
                    form.access_enabled = !form.access_enabled;
                }
                KeyCode::Backspace => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if let Some(buf) = form.active_field_mut() {
                        buf.push(c);
                    }
                }
                KeyCode::Enter => {
                    let submitted = form.clone();
                    app.modal = Modal::None;
                    return PendingAction::SubmitNewResource(submitted);
                }
                _ => {}
            }
            return PendingAction::None;
        }
        Modal::ConfirmDelete { kind, target } => {
            match code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let k = kind.clone();
                    let t = target.clone();
                    app.modal = Modal::None;
                    return PendingAction::ConfirmDelete { kind: k, target: t };
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                    app.modal = Modal::None;
                }
                _ => {}
            }
            return PendingAction::None;
        }
    }

    match code {
        KeyCode::Esc if app.busy_label.is_some() => return PendingAction::CancelBusy,
        KeyCode::Char('q') => app.should_quit = true,
        KeyCode::Char('1') => app.select_tab(0),
        KeyCode::Char('2') => app.select_tab(1),
        KeyCode::Char('3') => app.select_tab(2),
        KeyCode::Char('4') => app.select_tab(3),
        KeyCode::Char('5') => app.select_tab(4),
        KeyCode::Tab => app.next_tab(),
        KeyCode::BackTab => app.prev_tab(),
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::Char('/') => app.filtering = true,
        KeyCode::Char('?') => app.modal = Modal::Help,
        KeyCode::Char('p') => open_profile_switcher(app),
        KeyCode::Char('r') => return PendingAction::Refresh,
        KeyCode::Char('n') => match app.tab {
            Tab::Tunnels => {
                app.modal = Modal::CreateTunnel {
                    name: String::new(),
                };
            }
            Tab::Networks => {
                let default_tunnel = app
                    .live
                    .tunnels
                    .first()
                    .map(|t| t.name.clone())
                    .unwrap_or_default();
                app.modal = Modal::AddCidrRoute(AddCidrRouteForm::new(default_tunnel));
            }
            Tab::Access => {
                app.modal =
                    Modal::CreatePolicy(CreatePolicyForm::new(&app.profile.config.base_domain));
            }
            Tab::Resources | Tab::Manifest => {
                let default_tunnel = app
                    .live
                    .tunnels
                    .first()
                    .map(|t| t.name.clone())
                    .unwrap_or_default();
                app.modal = Modal::NewResource(NewResourceForm::new(
                    default_tunnel,
                    &app.profile.config.base_domain,
                ));
            }
        },
        KeyCode::Char('v') if app.tab == Tab::Networks => {
            app.modal = Modal::CreateVnet(CreateVnetForm::new());
        }
        KeyCode::Char('s') if app.tab == Tab::Access => {
            app.modal = Modal::CreateServiceToken(CreateServiceTokenForm::new());
        }
        KeyCode::Char('R') if app.tab == Tab::Access => {
            return PendingAction::RefreshSelectedServiceToken;
        }
        KeyCode::Char('c') if app.tab == Tab::Resources => return PendingAction::CopySelected,
        KeyCode::Char('c') => {
            app.modal = Modal::CreateTunnel {
                name: String::new(),
            };
        }
        KeyCode::Char('t') if app.tab == Tab::Tunnels => return PendingAction::CopyTunnelToken,
        KeyCode::Char('b') if app.tab == Tab::Tunnels => {
            if let Some(row) = app.selected_row() {
                app.modal = Modal::Bootstrap {
                    tunnel: row.name,
                    format: BootstrapFormat::Systemd,
                };
            }
        }
        KeyCode::Char('a') if app.tab == Tab::Resources => {
            return PendingAction::ToggleAccessSelected;
        }
        KeyCode::Char('f') if app.tab == Tab::Resources => {
            return PendingAction::ToggleForwardSelected;
        }
        KeyCode::Char('F') => return PendingAction::StopAllForwards,
        KeyCode::Char('a') if app.tab == Tab::Manifest => return PendingAction::ApplyManifest,
        KeyCode::Char('e') if app.tab == Tab::Manifest => return PendingAction::ExportManifest,
        KeyCode::Char('P') if app.tab == Tab::Manifest => {
            app.prune_manifest = !app.prune_manifest;
            app.recompute_manifest_diff();
            app.status_banner = format!(
                "Manifest prune mode: {}",
                if app.prune_manifest { "ON" } else { "OFF" }
            );
        }
        KeyCode::Char('L') if app.tab == Tab::Access => {
            if let Some(hostname) = first_access_target(app) {
                return PendingAction::StartAccessLogin {
                    hostname,
                    resume: ResumeAfterLogin::None,
                };
            }
            app.modal = Modal::Message {
                title: "Access Login".into(),
                body: "No Access-protected resource found. Run `sima access login <hostname>`."
                    .into(),
                copy_text: None,
            };
        }
        KeyCode::Char('X') if app.tab == Tab::Access => return PendingAction::AccessLogout,
        KeyCode::Enter if app.tab == Tab::Resources => {
            return PendingAction::ConnectSelected { raw_openssh: false };
        }
        KeyCode::Char('R') if app.tab == Tab::Resources => {
            return PendingAction::ConnectSelected { raw_openssh: true };
        }
        KeyCode::Char('x') => {
            if let Some(row) = app.selected_row() {
                let kind = match app.tab {
                    Tab::Resources => "resource",
                    Tab::Tunnels => "tunnel",
                    Tab::Networks if row.protocol == "CIDR" => "cidr_route",
                    Tab::Networks if row.protocol == "VNET" => "vnet",
                    Tab::Access if row.exposure == "Policy" => "policy",
                    Tab::Access if row.exposure == "Service" => "service_token",
                    _ => return PendingAction::None,
                };
                let target = if kind == "resource" { row.name } else { row.id };
                app.modal = Modal::ConfirmDelete {
                    kind: kind.into(),
                    target,
                };
            }
        }
        _ => {}
    }
    PendingAction::None
}
