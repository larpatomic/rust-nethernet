mod app;
mod prismarine;
mod render;

use std::{io, sync::Arc, time::Duration};

use anyhow::Context;
use app::{Action, App, UiEvent, UiStage};
use crossterm::{
    event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use futures_util::StreamExt;
use ratatui::{Terminal, backend::CrosstermBackend};
use rust_nethernet::{AuthFlow, NetherNetClient, NetherNetConfig, NetherNetSession, RealmsClient};
use tokio::sync::mpsc;

use prismarine::PrismarineAuthFlow;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut app = App::new();
    let config = NetherNetConfig::default();
    let (ui_tx, mut ui_rx) = mpsc::unbounded_channel();
    let mut auth_flow: Option<Arc<PrismarineAuthFlow>> = None;

    enable_raw_mode().context("enable terminal raw mode")?;
    let _restore = TerminalRestore;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).context("enter alternate terminal screen")?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).context("create terminal")?;
    terminal.clear().context("clear terminal")?;

    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        terminal
            .draw(|frame| render::draw(frame, &app))
            .context("draw terminal UI")?;

        tokio::select! {
            _ = tick.tick() => {}
            event = events.next() => {
                match event {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        if key.code == KeyCode::Char('c')
                            && key.modifiers.contains(KeyModifiers::CONTROL)
                        {
                            break;
                        }
                        match app.handle_key(key) {
                            Action::None => {}
                            Action::Quit => break,
                            Action::StartAuth => {
                                match start_auth(&config, ui_tx.clone()) {
                                    Ok(flow) => auth_flow = Some(flow),
                                    Err(error) => app.apply(UiEvent::Error {
                                        stage: UiStage::Auth,
                                        message: error.to_string(),
                                    }),
                                }
                            }
                            Action::JoinRealm(invite) => {
                                if let Some(session) = app.take_session() {
                                    tokio::spawn(async move {
                                        let _ = session.close().await;
                                    });
                                }
                                let Some(auth) = auth_flow.clone() else {
                                    app.apply(UiEvent::Error {
                                        stage: UiStage::Realm,
                                        message: "authentication is not initialized".to_owned(),
                                    });
                                    continue;
                                };
                                spawn_realm_join(
                                    invite,
                                    config.clone(),
                                    auth,
                                    ui_tx.clone(),
                                );
                            }
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(error).context("read terminal event"),
                    None => break,
                }
            }
            event = ui_rx.recv() => {
                let Some(event) = event else { break; };
                app.apply(event);
            }
        }
    }
    if let Some(session) = app.take_session() {
        session.close().await.context("close NetherNet session")?;
    }
    Ok(())
}

fn start_auth(
    config: &NetherNetConfig,
    ui_tx: mpsc::UnboundedSender<UiEvent>,
) -> anyhow::Result<Arc<PrismarineAuthFlow>> {
    let auth = Arc::new(PrismarineAuthFlow::discover(config)?);
    let mut prompts = auth.subscribe_device_codes();
    let flow = auth.clone();
    tokio::spawn(async move {
        let authentication = auth.authenticate_with_services();
        tokio::pin!(authentication);
        loop {
            tokio::select! {
                result = &mut authentication => {
                    let event = match result {
                        Ok(authorization) => {
                            if authorization.has_minecraft_services_token() {
                                let _ = ui_tx.send(UiEvent::Log(
                                    "Bedrock services authorization acquired".to_owned(),
                                ));
                            }
                            UiEvent::Authenticated {
                                user_hash: authorization.user_hash().to_owned(),
                            }
                        }
                        Err(error) => UiEvent::Error {
                            stage: UiStage::Auth,
                            message: error.to_string(),
                        },
                    };
                    let _ = ui_tx.send(event);
                    break;
                }
                prompt = prompts.recv() => {
                    match prompt {
                        Ok(prompt) => {
                            let _ = ui_tx.send(UiEvent::DeviceCode(prompt));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                            let _ = ui_tx.send(UiEvent::Log(format!(
                                "device-code updates lagged by {count} messages"
                            )));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {}
                    }
                }
            }
        }
    });
    Ok(flow)
}

fn spawn_realm_join(
    invite: String,
    config: NetherNetConfig,
    auth: Arc<PrismarineAuthFlow>,
    ui_tx: mpsc::UnboundedSender<UiEvent>,
) {
    tokio::spawn(async move {
        let result = async {
            let realms_auth: Arc<dyn AuthFlow> = auth;
            let realms = RealmsClient::new(&config, realms_auth)?;
            realms.resolve_and_join(&invite).await
        }
        .await;
        let connection = match result {
            Ok(connection) => connection,
            Err(error) => {
                let _ = ui_tx.send(UiEvent::Error {
                    stage: UiStage::Realm,
                    message: error.to_string(),
                });
                return;
            }
        };
        let nethernet = connection.join.nethernet.clone();
        let _ = ui_tx.send(UiEvent::RealmJoined(Box::new(connection)));

        let Some(parameters) = nethernet else {
            let _ = ui_tx.send(UiEvent::Log(
                "Mojang returned a direct RakNet address; no NetherNet signaling extension"
                    .to_owned(),
            ));
            return;
        };
        let result = match NetherNetClient::new(config) {
            Ok(client) => {
                client
                    .connect_relay(
                        parameters.signaling_endpoint,
                        &parameters.network_id,
                        &parameters.authorization,
                    )
                    .await
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(session) => spawn_session_tasks(Arc::new(session), ui_tx),
            Err(error) => {
                let _ = ui_tx.send(UiEvent::Error {
                    stage: UiStage::Session,
                    message: error.to_string(),
                });
            }
        }
    });
}

fn spawn_session_tasks(session: Arc<NetherNetSession>, ui_tx: mpsc::UnboundedSender<UiEvent>) {
    let _ = ui_tx.send(UiEvent::SessionConnected(session.clone()));

    let telemetry_session = session.clone();
    let telemetry_tx = ui_tx.clone();
    tokio::spawn(async move {
        let mut events = telemetry_session.subscribe();
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let snapshot = telemetry_session.snapshot().await;
                    if telemetry_tx.send(UiEvent::Snapshot(snapshot)).is_err() {
                        break;
                    }
                }
                event = events.recv() => {
                    match event {
                        Ok(event) => {
                            if matches!(event, rust_nethernet::transport::TransportEvent::PacketReceived { .. }) {
                                continue;
                            }
                            if telemetry_tx.send(UiEvent::Transport(event)).is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                            let _ = telemetry_tx.send(UiEvent::Log(format!(
                                "transport telemetry lagged by {count} events"
                            )));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            match session.receive().await {
                Ok(Some(_packet)) => {}
                Ok(None) => break,
                Err(error) => {
                    let _ = ui_tx.send(UiEvent::Error {
                        stage: UiStage::Session,
                        message: error.to_string(),
                    });
                    break;
                }
            }
        }
    });
}

struct TerminalRestore;

impl Drop for TerminalRestore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}
