use crate::ssh::RusshSession;
use crossterm::event::{KeyCode, KeyModifiers};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Widget};

use std::num::NonZeroU16;

pub struct ActiveSshView {
    pub session: RusshSession,
    pub parser: vt100::Parser,
    pub sidebar_visible: bool,
    pub prefix_armed: bool,
    pub selected_fwd: usize,
    pub add_forward: Option<AddForwardPrompt>,
    pub last_notice: Option<String>,
    last_size: (u16, u16),
}

pub struct AddForwardPrompt {
    pub is_remote: bool,
    pub input: String,
}

impl ActiveSshView {
    pub fn new(session: RusshSession, cols: u16, rows: u16) -> Self {
        let cols = cols.max(20);
        let rows = rows.max(5);
        let nz_rows = NonZeroU16::new(rows).expect("rows >= 5");
        let nz_cols = NonZeroU16::new(cols).expect("cols >= 20");
        Self {
            session,
            parser: vt100::Parser::new(nz_rows, nz_cols, 1000),
            sidebar_visible: true,
            prefix_armed: false,
            selected_fwd: 0,
            add_forward: None,
            last_notice: None,
            last_size: (cols, rows),
        }
    }

    /// Pull any pending remote PTY output into the VT100 screen parser.
    pub fn pump_output(&mut self) {
        for chunk in self.session.drain_output() {
            self.parser.process(&chunk);
        }
    }

    /// Sync PTY dimensions when the terminal pane resizes.
    pub fn ensure_size(&mut self, cols: u16, rows: u16) {
        let cols = cols.max(20);
        let rows = rows.max(5);
        if (cols, rows) != self.last_size {
            self.last_size = (cols, rows);
            let nz_rows = NonZeroU16::new(rows).expect("rows >= 5");
            let nz_cols = NonZeroU16::new(cols).expect("cols >= 20");
            self.parser.screen_mut().set_size(nz_rows, nz_cols);
            self.session.resize(cols, rows);
        }
    }
}

/// Convert a Crossterm key event to terminal escape bytes for the remote PTY.
pub fn key_to_vt_bytes(code: KeyCode, modifiers: KeyModifiers) -> Option<Vec<u8>> {
    if modifiers.contains(KeyModifiers::CONTROL)
        && let KeyCode::Char(c) = code
    {
        let upper = c.to_ascii_uppercase() as u8;
        if upper.is_ascii_uppercase() {
            return Some(vec![upper - b'@']);
        }
        if c == ']' {
            return Some(vec![0x1d]);
        }
    }

    match code {
        KeyCode::Char(c) => {
            let mut buf = [0u8; 4];
            let s = c.encode_utf8(&mut buf);
            if modifiers.contains(KeyModifiers::ALT) {
                let mut out = vec![0x1b];
                out.extend_from_slice(s.as_bytes());
                Some(out)
            } else {
                Some(s.as_bytes().to_vec())
            }
        }
        KeyCode::Enter => Some(vec![b'\r']),
        KeyCode::Backspace => Some(vec![0x7f]),
        KeyCode::Tab => Some(vec![b'\t']),
        KeyCode::BackTab => Some(b"\x1b[Z".to_vec()),
        KeyCode::Esc => Some(vec![0x1b]),
        KeyCode::Up => Some(b"\x1b[A".to_vec()),
        KeyCode::Down => Some(b"\x1b[B".to_vec()),
        KeyCode::Right => Some(b"\x1b[C".to_vec()),
        KeyCode::Left => Some(b"\x1b[D".to_vec()),
        KeyCode::Home => Some(b"\x1b[H".to_vec()),
        KeyCode::End => Some(b"\x1b[F".to_vec()),
        KeyCode::Delete => Some(b"\x1b[3~".to_vec()),
        KeyCode::PageUp => Some(b"\x1b[5~".to_vec()),
        KeyCode::PageDown => Some(b"\x1b[6~".to_vec()),
        _ => None,
    }
}

pub fn render_active_session(frame: &mut Frame, view: &mut ActiveSshView) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let prefix_tag = if view.prefix_armed {
        Span::styled(
            " [PREFIX Ctrl+] ARMED: s=sidebar f=-L r=-R x=close d=detach] ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(
                " ● russh · 127.0.0.1:{} · HostKeyAlias: {}:22 ",
                view.session.local_forwarder_port, view.session.hostname
            ),
            Style::default().fg(Color::Green),
        )
    };

    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            format!(" {}@{} ", view.session.user, view.session.hostname),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        prefix_tag,
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Active SSH Session "),
    );
    frame.render_widget(header, outer[0]);

    let body = if view.sidebar_visible {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
            .split(outer[1])
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(100)])
            .split(outer[1])
    };

    let term_block = Block::default().borders(Borders::ALL).title(" Terminal ");
    let inner = term_block.inner(body[0]);
    view.ensure_size(inner.width, inner.height);
    frame.render_widget(term_block, body[0]);
    frame.render_widget(VtScreenWidget(view.parser.screen()), inner);

    if view.sidebar_visible && body.len() > 1 {
        let forwards = view.session.forwards();
        let items: Vec<ListItem> = if forwards.is_empty() {
            vec![ListItem::new(Line::from(Span::styled(
                "No active forwards.\nPress Ctrl+] f (-L) or Ctrl+] r (-R).",
                Style::default().fg(Color::DarkGray),
            )))]
        } else {
            forwards
                .iter()
                .enumerate()
                .map(|(i, f)| {
                    let flag = if f.is_remote { "-R" } else { "-L" };
                    let arrow = if f.is_remote { "←" } else { "→" };
                    let style = if i == view.selected_fwd {
                        Style::default().bg(Color::DarkGray)
                    } else {
                        Style::default()
                    };
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            format!("{flag} :{} ", f.rule.bind_port),
                            Style::default().fg(Color::Cyan),
                        ),
                        Span::raw(format!(
                            "{arrow} {}:{} ",
                            f.rule.target_host, f.rule.target_port
                        )),
                        Span::styled("[OPEN]", Style::default().fg(Color::Green)),
                    ]))
                    .style(style)
                })
                .collect()
        };
        let sidebar = List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Live Forwards ({}) ", forwards.len())),
        );
        frame.render_widget(sidebar, body[1]);
    }

    let footer_text = view.last_notice.as_deref().unwrap_or(
        " [Ctrl+] s] Sidebar  [Ctrl+] f] Add -L  [Ctrl+] r] Add -R  [Ctrl+] x] Close Fwd  [Ctrl+] d] Detach",
    );
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            footer_text,
            Style::default().fg(Color::Gray),
        ))),
        outer[2],
    );

    if let Some(prompt) = &view.add_forward {
        let area = centered_box(60, 26, frame.area());
        frame.render_widget(Clear, area);
        let kind = if prompt.is_remote {
            "Add Remote Forward (-R remote_port:local_host:local_port)"
        } else {
            "Add Local Forward (-L local_port:remote_host:remote_port)"
        };
        let modal = Paragraph::new(vec![
            Line::from("Format: bind_port:target_host:target_port (e.g. 15432:127.0.0.1:5432)"),
            Line::from(""),
            Line::from(vec![
                Span::styled("▶ Rule: ", Style::default().fg(Color::Cyan)),
                Span::raw(prompt.input.as_str()),
            ]),
            Line::from(""),
            Line::from("Press [Enter] to start live forward, [Esc] to cancel."),
        ])
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" {kind} ")),
        );
        frame.render_widget(modal, area);
    }
}

struct VtScreenWidget<'a>(&'a vt100::Screen);

impl Widget for VtScreenWidget<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let screen = self.0;
        let (cur_row, cur_col) = screen.cursor_position();
        let show_cursor = !screen.hide_cursor();

        for row in 0..area.height {
            for col in 0..area.width {
                let Some(cell) = screen.cell(row, col) else {
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let mut fg = map_vt_color(cell.fgcolor());
                let mut bg = map_vt_color(cell.bgcolor());
                let mut mods = Modifier::empty();
                if cell.bold() {
                    mods |= Modifier::BOLD;
                }
                if cell.italic() {
                    mods |= Modifier::ITALIC;
                }
                if cell.underline() {
                    mods |= Modifier::UNDERLINED;
                }
                let is_cursor = show_cursor && row == cur_row && col == cur_col;
                if cell.inverse() ^ is_cursor {
                    std::mem::swap(&mut fg, &mut bg);
                    if fg == Color::Reset && bg == Color::Reset {
                        fg = Color::Black;
                        bg = Color::White;
                    }
                }
                let symbol = if cell.has_contents() {
                    cell.contents()
                } else {
                    " "
                };
                if let Some(dst) = buf.cell_mut((area.x + col, area.y + row)) {
                    dst.set_symbol(symbol)
                        .set_style(Style::default().fg(fg).bg(bg).add_modifier(mods));
                }
            }
        }
    }
}

fn map_vt_color(c: vt100::Color) -> Color {
    match c {
        vt100::Color::Default => Color::Reset,
        vt100::Color::Idx(i) => Color::Indexed(i),
        vt100::Color::Rgb(r, g, b) => Color::Rgb(r, g, b),
    }
}

fn centered_box(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ctrl_keys_and_arrows_to_vt_bytes() {
        assert_eq!(
            key_to_vt_bytes(KeyCode::Char('c'), KeyModifiers::CONTROL),
            Some(vec![0x03])
        );
        assert_eq!(
            key_to_vt_bytes(KeyCode::Up, KeyModifiers::NONE),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            key_to_vt_bytes(KeyCode::Enter, KeyModifiers::NONE),
            Some(vec![b'\r'])
        );
    }
}
