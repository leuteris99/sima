use super::app::{
    AddCidrRouteForm, App, CreatePolicyForm, CreateServiceTokenForm, CreateVnetForm, Modal,
    NewResourceForm, ProtectResourceForm, Tab,
};
use crate::bootstrap;
use crate::cli::BootstrapFormat;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Tabs, Wrap};

pub fn render(frame: &mut Frame, app: &App) {
    let has_tray = !app.active_forwards.is_empty();
    let constraints = if has_tray {
        vec![
            Constraint::Length(3), // Header
            Constraint::Length(3), // Tabs + filter
            Constraint::Min(7),    // Master/detail body
            Constraint::Length(3), // Live background forwards tray
            Constraint::Length(2), // Footer keybar
        ]
    } else {
        vec![
            Constraint::Length(3), // Header
            Constraint::Length(3), // Tabs + filter
            Constraint::Min(8),    // Master/detail body
            Constraint::Length(2), // Footer keybar
        ]
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(frame.area());

    render_header(frame, app, chunks[0]);
    render_tabs(frame, app, chunks[1]);
    render_body(frame, app, chunks[2]);
    if has_tray {
        render_forwards_tray(frame, app, chunks[3]);
        render_footer(frame, app, chunks[4]);
    } else {
        render_footer(frame, app, chunks[3]);
    }

    match &app.modal {
        Modal::None => {}
        Modal::Help => render_help_modal(frame),
        Modal::CommandPalette => render_palette_modal(frame),
        Modal::NewResource(form) => render_new_resource_modal(frame, form),
        Modal::ProtectResource(form) => render_protect_resource_modal(frame, form),
        Modal::ProfileSwitch { profiles, selected } => {
            render_profile_switch_modal(frame, profiles, *selected, &app.profile.name)
        }
        Modal::AddCidrRoute(form) => render_add_cidr_modal(frame, form),
        Modal::CreateVnet(form) => render_create_vnet_modal(frame, form),
        Modal::CreatePolicy(form) => render_create_policy_modal(frame, form),
        Modal::CreateServiceToken(form) => render_create_service_token_modal(frame, form),
        Modal::CreateTunnel { name } => render_create_tunnel_modal(frame, name),
        Modal::Bootstrap { tunnel, format } => render_bootstrap_modal(frame, tunnel, *format),
        Modal::ConfirmDelete { kind, target } => render_confirm_delete_modal(frame, kind, target),
        Modal::VerifyHostKey {
            hostname,
            algorithm,
            fingerprint,
            ..
        } => render_host_key_modal(frame, hostname, algorithm, fingerprint),
        Modal::SshAuthPrompt {
            hostname,
            user,
            input,
            ..
        } => render_ssh_auth_modal(frame, hostname, user, input),
        Modal::AccessLogin { hostname, url, .. } => {
            render_access_login_modal(frame, app.spinner_glyph(), hostname, url.as_deref())
        }
        Modal::Message {
            title,
            body,
            copy_text,
        } => render_message_modal(frame, title, body, copy_text.is_some()),
    }
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let domain = if app.profile.config.base_domain.is_empty() {
        "unconfigured"
    } else {
        app.profile.config.base_domain.as_str()
    };
    let drift = if app.manifest_diff.is_empty() {
        Span::styled("sima.yaml: ok", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            format!("sima.yaml: {} drift", app.manifest_diff.len()),
            Style::default().fg(Color::Yellow),
        )
    };
    let mut spans = vec![
        Span::styled(
            " ◆ SIMA ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" | "),
        Span::styled(&app.profile.name, Style::default().fg(Color::LightBlue)),
        Span::raw(format!(" ({domain}) | ")),
        Span::styled(&app.access_session_label, Style::default().fg(Color::Green)),
        Span::raw(" | "),
        drift,
    ];
    if !app.active_forwards.is_empty() {
        spans.push(Span::raw(" | "));
        spans.push(Span::styled(
            format!("Fwd: {}", app.active_forwards.len()),
            Style::default()
                .fg(Color::Magenta)
                .add_modifier(Modifier::BOLD),
        ));
    }
    spans.push(Span::raw(" | "));
    if let Some(label) = &app.busy_label {
        spans.push(Span::styled(
            format!("{} {} (Esc to cancel)", app.spinner_glyph(), label),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        spans.push(Span::styled(
            &app.status_banner,
            Style::default().fg(Color::Gray),
        ));
    }
    let block = Block::default().borders(Borders::ALL).title(" sima ");
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn render_tabs(frame: &mut Frame, app: &App, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(area);

    let titles: Vec<Line> = Tab::ALL.iter().map(|t| Line::from(t.label())).collect();
    let tabs = Tabs::new(titles)
        .select(app.tab as usize)
        .block(Block::default().borders(Borders::ALL).title(" Views "))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, split[0]);

    let filter_title = if app.filtering {
        " Filter (typing — Esc/Enter done) "
    } else {
        " / Filter "
    };
    let filter = Paragraph::new(app.filter.as_str())
        .block(Block::default().borders(Borders::ALL).title(filter_title));
    frame.render_widget(filter, split[1]);
}

fn render_body(frame: &mut Frame, app: &App, area: Rect) {
    let split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    let rows = app.active_rows();
    let items: Vec<ListItem> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let dot_color = match r.status {
                "healthy" => Color::Green,
                "degraded" => Color::Yellow,
                _ => Color::Red,
            };
            let exp_color = if r.exposure == "Public" || r.exposure == "Drift" {
                Color::Yellow
            } else {
                Color::Green
            };
            let style = if i == app.selected {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled("● ", Style::default().fg(dot_color)),
                Span::raw(format!("{:<18} ", r.name)),
                Span::styled(
                    format!("[{}] ", r.protocol),
                    Style::default().fg(Color::Cyan),
                ),
                Span::styled(format!("[{}]", r.exposure), Style::default().fg(exp_color)),
            ]))
            .style(style)
        })
        .collect();

    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(format!(
        " {} ({}) ",
        app.tab.label(),
        rows.len()
    )));
    frame.render_widget(list, split[0]);

    let inspector_lines: Vec<Line> = match rows.get(app.selected) {
        Some(row) => {
            let mut lines = vec![
                Line::from(Span::styled(
                    row.name.clone(),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    row.subtitle.clone(),
                    Style::default().fg(Color::DarkGray),
                )),
                Line::from(""),
            ];
            for (k, v) in &row.details {
                lines.push(Line::from(vec![
                    Span::styled(format!("{k}: "), Style::default().fg(Color::Gray)),
                    Span::raw(v.clone()),
                ]));
            }
            lines
        }
        None => vec![
            Line::from("No items loaded."),
            Line::from(""),
            Line::from(
                "Press [r] to refresh from Cloudflare, [c] on Tunnels to create a tunnel, or [n] to add a resource.",
            ),
        ],
    };

    let inspector = Paragraph::new(inspector_lines)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Inspector "));
    frame.render_widget(inspector, split[1]);
}

fn render_forwards_tray(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = Vec::new();
    for (i, fwd) in app.active_forwards.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw("  │  "));
        }
        spans.push(Span::styled("● ", Style::default().fg(Color::Green)));
        spans.push(Span::styled(
            format!("{} [{}]", fwd.resource_name, fwd.protocol),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(format!(" -> 127.0.0.1:{}", fwd.local_port)));
    }
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Active Local Forwards ([c] copy · [f] toggle/stop · [F] stop all) ");
    frame.render_widget(Paragraph::new(Line::from(spans)).block(block), area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let manifest_hints = format!(
        "[a] Apply  [e] Export -> sima.yaml  [P] Prune: {}  [r] Refresh  [p] Profile  [q] Quit",
        if app.prune_manifest { "ON" } else { "OFF" }
    );
    let hints: &str = match app.tab {
        Tab::Resources => {
            "[Enter] Connect  [R] Raw SSH  [f] Forward  [c] Copy  [n] New  [a] Protect/Unprotect  [x] Del  [p] Profile  [?] Help  [q] Quit"
        }
        Tab::Tunnels => {
            "[n/c] Create Tunnel  [b] Bootstrap  [t] Copy Token  [x] Delete  [r] Refresh  [p] Profile  [q] Quit"
        }
        Tab::Networks => {
            "[n] Add CIDR Route  [v] Create VNet  [x] Delete  [r] Refresh  [p] Profile  [q] Quit"
        }
        Tab::Access => {
            "[n] New Policy  [s] New Service Token  [R] Refresh Token  [L] Login  [X] Logout  [x] Delete  [r] Refresh  [q] Quit"
        }
        Tab::Manifest => manifest_hints.as_str(),
    };
    let footer = Paragraph::new(Line::from(Span::styled(
        format!(" {hints}"),
        Style::default().fg(Color::Gray),
    )));
    frame.render_widget(footer, area);
}

fn render_help_modal(frame: &mut Frame) {
    let area = centered_rect(74, 72, frame.area());
    frame.render_widget(Clear, area);
    let text = vec![
        Line::from("1–5 / Tab        Switch views"),
        Line::from("j/k or ↑/↓       Navigate list"),
        Line::from("/                Filter active view"),
        Line::from("p                Switch Cloudflare profile"),
        Line::from(
            "Enter            Connect (embedded russh / background TCP/RDP forward / browser)",
        ),
        Line::from("R (Tab 1)        Raw system OpenSSH handoff"),
        Line::from("f / F (Tab 1)    Start/stop background local forward / stop all forwards"),
        Line::from("c (Tab 1)        Copy active 127.0.0.1:<port> or hostname to clipboard"),
        Line::from("a (Tab 1)        Protect public resource (policy multi-select) or Unprotect"),
        Line::from("n (Tab 1/2/3/4)  Create Resource / Tunnel / CIDR Route / Access Policy"),
        Line::from("b / t (Tab 2)    Show Bootstrap snippets ([c] copy) / Copy Tunnel Token"),
        Line::from("v (Tab 3)        Create Virtual Network (VNet)"),
        Line::from("s / R (Tab 4)    Create Service Token / Refresh selected Service Token"),
        Line::from("L / X (Tab 4)    In-TUI Cloudflare Access login / Clear ~/.cloudflared cache"),
        Line::from("e / a / P (Tab 5) Export sima.yaml / Apply plan / Toggle --prune"),
        Line::from("r / Esc          Async refresh from Cloudflare / Cancel active task or modal"),
        Line::from("Ctrl+P / ? / q   Command Palette / Help / Quit"),
    ];
    let modal = Paragraph::new(text)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" sima Keybindings (Esc to close) "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_palette_modal(frame: &mut Frame) {
    let area = centered_rect(66, 56, frame.area());
    frame.render_widget(Clear, area);
    let text = vec![
        Line::from("  [r]  Refresh live Cloudflare state & manifest diff"),
        Line::from("  [p]  Switch Cloudflare profile"),
        Line::from("  [n]  New Resource Wizard (opt-in --access)"),
        Line::from("  [c]  Create remotely-managed tunnel"),
        Line::from("  [v]  Create Virtual Network (VNet)"),
        Line::from("  [s]  Create Cloudflare Access Service Token"),
        Line::from("  [e]  Export live Cloudflare state to sima.yaml"),
        Line::from("  [L]  Cloudflare Access login (in-TUI modal)"),
        Line::from("  [X]  Clear cached ~/.cloudflared tokens"),
    ];
    let modal = Paragraph::new(text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Command Palette (Esc to close) "),
    );
    frame.render_widget(modal, area);
}

fn render_new_resource_modal(frame: &mut Frame, form: &NewResourceForm) {
    let area = centered_rect(76, 68, frame.area());
    frame.render_widget(Clear, area);

    let field_line = |idx: usize, label: &str, val: &str| {
        let marker = if form.focus == idx { "▶ " } else { "  " };
        let style = if form.focus == idx {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{marker}{label:<16}: "), style),
            Span::raw(val.to_string()),
        ])
    };

    let access_val = if form.access_enabled {
        "[x] Enabled (--access: create Access App + attach reusable policies)"
    } else {
        "[ ] Disabled (Public — default without --access; Space to toggle)"
    };

    let mut lines = vec![
        Line::from(
            "Tab/Shift+Tab to move fields · Space on Access to toggle · Enter to create · Esc to cancel",
        ),
        Line::from(""),
        field_line(0, "Resource Name", &form.name),
        field_line(1, "Tunnel", &form.tunnel),
        field_line(2, "Origin Service", &form.service),
        field_line(3, "Hostname", &form.hostname),
        field_line(4, "CF Access", access_val),
    ];
    if form.access_enabled {
        lines.push(field_line(5, "Policies (csv)", &form.policies));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Planned Cloudflare API steps:"));
    lines.push(Line::from(
        "  1. PUT /accounts/{id}/cfd_tunnel/{tid}/configurations",
    ));
    lines.push(Line::from(
        "  2. POST /zones/{zid}/dns_records (proxied CNAME)",
    ));
    lines.push(Line::from(if form.access_enabled {
        "  3. POST /accounts/{id}/access/apps (destinations[] + reusable policies)"
    } else {
        "  3. Cloudflare Access: SKIPPED (Public)"
    }));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" New Resource Wizard "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_protect_resource_modal(frame: &mut Frame, form: &ProtectResourceForm) {
    let area = centered_rect(72, 62, frame.area());
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from(vec![
            Span::raw("Attach Cloudflare Access to "),
            Span::styled(
                format!("{} ({})", form.resource_name, form.hostname),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(
            "j/k move · Space toggle policy · [b] toggle browser terminal · Enter apply · Esc cancel",
        ),
        Line::from(""),
    ];

    if form.available_policies.is_empty() {
        lines.push(Line::from(
            "No reusable policies discovered yet. Type policy name(s) or ID(s) (csv):",
        ));
        lines.push(Line::from(vec![
            Span::styled("▶ Policies: ", Style::default().fg(Color::Cyan)),
            Span::raw(form.manual_policy.clone()),
        ]));
    } else {
        lines.push(Line::from("Reusable Access Policies:"));
        for (idx, name) in form.available_policies.iter().enumerate() {
            let checked = form.selected.get(idx).copied().unwrap_or(false);
            let marker = if form.cursor == idx { "▶ " } else { "  " };
            let box_str = if checked { "[x]" } else { "[ ]" };
            let style = if form.cursor == idx {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!("{marker}{box_str} {name}"),
                style,
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("Browser Terminal ([b]): ", Style::default().fg(Color::Gray)),
        Span::styled(
            if form.browser_terminal {
                "[x] Enabled (SSH/VNC/RDP)"
            } else {
                "[ ] Disabled"
            },
            Style::default().fg(if form.browser_terminal {
                Color::Green
            } else {
                Color::Gray
            }),
        ),
    ]));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Protect Resource with Cloudflare Access "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_profile_switch_modal(
    frame: &mut Frame,
    profiles: &[String],
    selected: usize,
    active_name: &str,
) {
    let area = centered_rect(54, 44, frame.area());
    frame.render_widget(Clear, area);

    let mut lines = vec![
        Line::from("Select Cloudflare profile (j/k · Enter to switch · Esc to cancel):"),
        Line::from(""),
    ];
    if profiles.is_empty() {
        lines.push(Line::from(
            "No saved profiles in config.yaml. Run `sima init` to add one.",
        ));
    } else {
        for (idx, name) in profiles.iter().enumerate() {
            let marker = if idx == selected { "▶ " } else { "  " };
            let active_tag = if name == active_name { " (active)" } else { "" };
            let style = if idx == selected {
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            lines.push(Line::from(Span::styled(
                format!("{marker}{name}{active_tag}"),
                style,
            )));
        }
    }

    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Switch Profile "),
    );
    frame.render_widget(modal, area);
}

fn render_add_cidr_modal(frame: &mut Frame, form: &AddCidrRouteForm) {
    let area = centered_rect(66, 46, frame.area());
    frame.render_widget(Clear, area);
    let field = |idx: usize, label: &str, val: &str| {
        let marker = if form.focus == idx { "▶ " } else { "  " };
        let style = if form.focus == idx {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{marker}{label:<16}: "), style),
            Span::raw(val.to_string()),
        ])
    };
    let lines = vec![
        Line::from("Tab/Shift+Tab move · Enter create · Esc cancel"),
        Line::from(""),
        field(0, "Network CIDR", &form.cidr),
        field(1, "Tunnel", &form.tunnel),
        field(2, "VNet (optional)", &form.vnet),
        field(3, "Comment", &form.comment),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Add Private Network CIDR Route "),
    );
    frame.render_widget(modal, area);
}

fn render_create_vnet_modal(frame: &mut Frame, form: &CreateVnetForm) {
    let area = centered_rect(60, 36, frame.area());
    frame.render_widget(Clear, area);
    let field = |idx: usize, label: &str, val: &str| {
        let marker = if form.focus == idx { "▶ " } else { "  " };
        let style = if form.focus == idx {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{marker}{label:<14}: "), style),
            Span::raw(val.to_string()),
        ])
    };
    let lines = vec![
        Line::from("Tab move · Enter create · Esc cancel"),
        Line::from(""),
        field(0, "VNet Name", &form.name),
        field(1, "Comment", &form.comment),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Create Virtual Network "),
    );
    frame.render_widget(modal, area);
}

fn render_create_policy_modal(frame: &mut Frame, form: &CreatePolicyForm) {
    let area = centered_rect(68, 46, frame.area());
    frame.render_widget(Clear, area);
    let field = |idx: usize, label: &str, val: &str| {
        let marker = if form.focus == idx { "▶ " } else { "  " };
        let style = if form.focus == idx {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{marker}{label:<18}: "), style),
            Span::raw(val.to_string()),
        ])
    };
    let rule_hint = match form.decision() {
        "non_identity" => "Service Token ID (or blank = everyone)",
        _ => "Email / Domain (blank = everyone)",
    };
    let lines = vec![
        Line::from("Tab move · Space on Decision to cycle · Enter create · Esc cancel"),
        Line::from(""),
        field(0, "Policy Name", &form.name),
        field(1, "Decision", &format!("< {} > (Space)", form.decision())),
        field(2, rule_hint, &form.rule_value),
    ];
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Create Reusable Access Policy "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_create_service_token_modal(frame: &mut Frame, form: &CreateServiceTokenForm) {
    let area = centered_rect(62, 38, frame.area());
    frame.render_widget(Clear, area);
    let field = |idx: usize, label: &str, val: &str| {
        let marker = if form.focus == idx { "▶ " } else { "  " };
        let style = if form.focus == idx {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        Line::from(vec![
            Span::styled(format!("{marker}{label:<14}: "), style),
            Span::raw(val.to_string()),
        ])
    };
    let lines = vec![
        Line::from("Tab move · Enter create (secret shown once + [c] copy) · Esc cancel"),
        Line::from(""),
        field(0, "Token Name", &form.name),
        field(1, "Duration", &form.duration),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Create Cloudflare Access Service Token "),
    );
    frame.render_widget(modal, area);
}

fn render_create_tunnel_modal(frame: &mut Frame, name: &str) {
    let area = centered_rect(58, 30, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Create a remotely-managed Cloudflare Tunnel (config_src: cloudflare):"),
        Line::from(""),
        Line::from(vec![
            Span::styled("▶ Tunnel Name: ", Style::default().fg(Color::Cyan)),
            Span::raw(name.to_string()),
        ]),
        Line::from(""),
        Line::from("Press [Enter] to create, [Esc] to cancel."),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Create Tunnel "),
    );
    frame.render_widget(modal, area);
}

fn render_bootstrap_modal(frame: &mut Frame, tunnel: &str, format: BootstrapFormat) {
    let area = centered_rect(82, 64, frame.area());
    frame.render_widget(Clear, area);
    let snippet = bootstrap::render_snippet(tunnel, format);
    let mut lines = vec![
        Line::from(Span::styled(
            "Switch format: [1] systemd  [2] docker  [3] compose  [4] sh  ·  [c] Copy Snippet  ·  [Esc] close",
            Style::default().fg(Color::Cyan),
        )),
        Line::from(""),
    ];
    for l in snippet.lines() {
        lines.push(Line::from(l.to_string()));
    }
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Bootstrap '{tunnel}' ({format:?}) ")),
        )
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, area);
}

fn render_confirm_delete_modal(frame: &mut Frame, kind: &str, target: &str) {
    let area = centered_rect(60, 30, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from(format!("Delete {kind} '{target}' from Cloudflare?")),
        Line::from(""),
        Line::from(Span::styled(
            "[y] Confirm Delete   [Esc / n] Cancel",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
    ];
    let modal = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Confirm Deletion "),
    );
    frame.render_widget(modal, area);
}

fn render_host_key_modal(frame: &mut Frame, hostname: &str, algorithm: &str, fingerprint: &str) {
    let area = centered_rect(72, 42, frame.area());
    frame.render_widget(Clear, area);
    let lines = vec![
        Line::from("Unknown SSH host key — verifying against logical HostKeyAlias:"),
        Line::from(""),
        Line::from(vec![
            Span::styled("  HostKeyAlias : ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{hostname}:22"),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Algorithm    : ", Style::default().fg(Color::Gray)),
            Span::raw(algorithm.to_string()),
        ]),
        Line::from(vec![
            Span::styled("  Fingerprint  : ", Style::default().fg(Color::Gray)),
            Span::styled(fingerprint.to_string(), Style::default().fg(Color::Yellow)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "[s] Save to ~/.ssh/known_hosts   [o] Trust Once   [Esc] Cancel",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Verify SSH Host Key "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_ssh_auth_modal(frame: &mut Frame, hostname: &str, user: &str, input: &str) {
    let area = centered_rect(66, 36, frame.area());
    frame.render_widget(Clear, area);
    let masked = "•".repeat(input.chars().count());
    let lines = vec![
        Line::from(format!(
            "SSH authentication required for {user}@{hostname} (agent/unencrypted keys rejected):"
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "▶ Password / Passphrase: ",
                Style::default().fg(Color::Cyan),
            ),
            Span::raw(masked),
        ]),
        Line::from(""),
        Line::from("Press [Enter] to retry authentication, [Esc] to cancel."),
    ];
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" SSH Authentication "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_access_login_modal(frame: &mut Frame, spinner: &str, hostname: &str, url: Option<&str>) {
    let area = centered_rect(76, 44, frame.area());
    frame.render_widget(Clear, area);
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{spinner} "),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "Waiting for Cloudflare Access login for {hostname}..."
            )),
        ]),
        Line::from(""),
    ];
    match url {
        Some(u) => {
            lines.push(Line::from(Span::styled(
                "Login URL:",
                Style::default().fg(Color::Gray),
            )));
            lines.push(Line::from(Span::styled(
                u.to_string(),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::UNDERLINED),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "[o] Open in Browser   [c] Copy URL   [Esc] Cancel",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            )));
        }
        None => {
            lines.push(Line::from("Starting `cloudflared access login --quiet`..."));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "[Esc] Cancel",
                Style::default().fg(Color::Gray),
            )));
        }
    }

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Cloudflare Access Login "),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn render_message_modal(frame: &mut Frame, title: &str, body: &str, has_copy: bool) {
    let area = centered_rect(68, 46, frame.area());
    frame.render_widget(Clear, area);
    let mut lines: Vec<Line> = body.lines().map(|l| Line::from(l.to_string())).collect();
    lines.push(Line::from(""));
    let hint = if has_copy {
        "[c] Copy to Clipboard   [Esc / Enter] Dismiss"
    } else {
        "Press [Esc] or [Enter] to dismiss"
    };
    lines.push(Line::from(Span::styled(
        hint,
        Style::default().fg(Color::Gray),
    )));
    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {title} ")),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(modal, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
