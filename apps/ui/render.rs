use std::time::Duration;

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Gauge, Paragraph, Tabs, Wrap},
};

use crate::app::{App, Screen};

const ACCENT: Color = Color::Cyan;

pub(crate) fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    let regions = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(area);
    draw_tabs(frame, regions[0], app.screen);
    match app.screen {
        Screen::Auth => draw_auth(frame, regions[1], app),
        Screen::Realm => draw_realm(frame, regions[1], app),
        Screen::Session => draw_session(frame, regions[1], app),
    }
    draw_footer(frame, regions[2], app);
}

fn draw_tabs(frame: &mut Frame<'_>, area: Rect, screen: Screen) {
    let selected = match screen {
        Screen::Auth => 0,
        Screen::Realm => 1,
        Screen::Session => 2,
    };
    let tabs = Tabs::new([
        "1  Microsoft Login",
        "2  Realm Joiner",
        "3  Session Monitor",
    ])
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" rust-nethernet  |  Bedrock 26.44 "),
    )
    .select(selected)
    .highlight_style(Style::default().fg(ACCENT).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, area);
}

fn draw_auth(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let content = if let Some(prompt) = &app.device_code {
        let link = prompt
            .verification_uri_complete
            .as_ref()
            .unwrap_or(&prompt.verification_uri);
        Text::from(vec![
            Line::from(Span::styled(
                "Microsoft device login",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )),
            Line::default(),
            Line::from(vec![
                Span::raw("Open: "),
                Span::styled(link.as_str(), ACCENT),
            ]),
            Line::from(vec![
                Span::raw("Code: "),
                Span::styled(
                    &prompt.user_code,
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::default(),
            Line::from("Waiting for Microsoft authorization..."),
        ])
    } else {
        let status = if app.auth_busy {
            "Requesting a Microsoft device code..."
        } else {
            "Enter your registered Microsoft public-client application ID, then press Enter."
        };
        Text::from(vec![
            Line::from(Span::styled(
                "OAuth public client ID",
                Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
            )),
            Line::default(),
            Line::from(Span::styled(
                format!("> {}", app.client_id_input),
                Style::default().fg(Color::White),
            )),
            Line::default(),
            Line::from(status),
            Line::from("You can prefill this with RUST_NETHERNET_CLIENT_ID."),
        ])
    };
    frame.render_widget(
        Paragraph::new(content)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Authentication "),
            )
            .wrap(Wrap { trim: false }),
        inset(area),
    );
}

fn draw_realm(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let status = if app.realm_busy {
        "Resolving invite, accepting membership, and requesting join metadata..."
    } else {
        "Enter a raw invite code or https://realms.gg link, then press Enter."
    };
    let content = Text::from(vec![
        Line::from(Span::styled(
            "Bedrock Realm invite",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::default(),
        Line::from(format!("> {}", app.realm_input)),
        Line::default(),
        Line::from(status),
        Line::from("Joining an unaccepted link adds that Realm to the Xbox account."),
    ]);
    frame.render_widget(
        Paragraph::new(content)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Realm Joiner "),
            )
            .wrap(Wrap { trim: false }),
        inset(area),
    );
}

fn draw_session(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let columns = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(inset(area));
    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),
            Constraint::Length(3),
            Constraint::Min(5),
        ])
        .split(columns[0]);

    let realm = app.realm_name.as_deref().unwrap_or("Unknown Realm");
    let address = app.realm_address.as_deref().unwrap_or("not received");
    let session_state = app.session_state().map_or_else(
        || "No NetherNet extension".to_owned(),
        |state| format!("{state:?}"),
    );
    let summary = Text::from(vec![
        Line::from(vec![Span::raw("Realm: "), Span::styled(realm, ACCENT)]),
        Line::from(format!("Direct address: {address}")),
        Line::from(format!("Session: {session_state}")),
        Line::from(format!("WebRTC: {:?}", app.connection_state)),
        Line::from(format!(
            "ICE candidates: {} local / {} remote",
            app.local_candidates, app.remote_candidates
        )),
        Line::from(format!("Uptime: {}", format_duration(app.snapshot.uptime))),
    ]);
    frame.render_widget(
        Paragraph::new(summary).block(Block::default().borders(Borders::ALL).title(" Connection ")),
        left[0],
    );

    let rtt_ms = app
        .snapshot
        .round_trip_time
        .unwrap_or_default()
        .as_secs_f64()
        * 1_000.0;
    let ratio = (rtt_ms / 500.0).clamp(0.0, 1.0);
    frame.render_widget(
        Gauge::default()
            .block(Block::default().borders(Borders::ALL).title(" ICE RTT "))
            .gauge_style(Style::default().fg(if rtt_ms < 150.0 {
                Color::Green
            } else {
                Color::Yellow
            }))
            .ratio(ratio)
            .label(if app.snapshot.round_trip_time.is_some() {
                format!("{rtt_ms:.1} ms")
            } else {
                "not available".to_owned()
            }),
        left[1],
    );

    let packets = Text::from(vec![
        Line::from(format!(
            "Packets  sent {:>10}   received {:>10}",
            app.snapshot.packets_sent, app.snapshot.packets_received
        )),
        Line::from(format!(
            "Frames   sent {:>10}   received {:>10}",
            app.snapshot.frames_sent, app.snapshot.frames_received
        )),
        Line::from(format!(
            "Bytes    sent {:>10}   received {:>10}",
            app.snapshot.bytes_sent, app.snapshot.bytes_received
        )),
    ]);
    frame.render_widget(
        Paragraph::new(packets).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Packet statistics "),
        ),
        left[2],
    );

    let height = usize::from(columns[1].height.saturating_sub(2));
    let log_lines = app
        .log_lines()
        .rev()
        .take(height)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(Line::from)
        .collect::<Vec<_>>();
    frame.render_widget(
        Paragraph::new(log_lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Connection log "),
            )
            .wrap(Wrap { trim: false }),
        columns[1],
    );
}

fn draw_footer(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let message = app.error.as_deref().unwrap_or(match app.screen {
        Screen::Auth => "Enter: login  |  Esc: quit  |  Ctrl-C: quit",
        Screen::Realm => "Enter: join  |  Esc: login  |  Ctrl-C: quit",
        Screen::Session => "Esc: Realm joiner  |  q/Ctrl-C: quit",
    });
    let style = if app.error.is_some() {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };
    frame.render_widget(
        Paragraph::new(message)
            .style(style)
            .alignment(Alignment::Center)
            .block(Block::default().borders(Borders::ALL)),
        area,
    );
}

fn inset(area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);
    let horizontal = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .split(vertical[1]);
    horizontal[1]
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3_600,
        (seconds / 60) % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;

    #[test]
    fn all_views_render_at_typical_terminal_size() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = App::new("client-id".to_owned());
        for screen in [Screen::Auth, Screen::Realm, Screen::Session] {
            app.screen = screen;
            terminal.draw(|frame| draw(frame, &app)).unwrap();
        }
    }
}
