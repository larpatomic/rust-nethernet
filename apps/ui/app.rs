use std::{collections::VecDeque, sync::Arc};

use crossterm::event::{KeyCode, KeyEvent};
use rust_nethernet::{
    DeviceCodePrompt, NetherNetSession, RealmConnection, SessionSnapshot, SessionState,
    transport::{TransportConnectionState, TransportEvent},
};

const MAX_LOG_LINES: usize = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Screen {
    Auth,
    Realm,
    Session,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum UiStage {
    Auth,
    Realm,
    Session,
}

pub(crate) enum UiEvent {
    DeviceCode(DeviceCodePrompt),
    Authenticated { user_hash: String },
    RealmJoined(Box<RealmConnection>),
    SessionConnected(Arc<NetherNetSession>),
    Snapshot(SessionSnapshot),
    Transport(TransportEvent),
    Log(String),
    Error { stage: UiStage, message: String },
}

pub(crate) enum Action {
    None,
    Quit,
    StartAuth(String),
    JoinRealm(String),
}

pub(crate) struct App {
    pub screen: Screen,
    pub client_id_input: String,
    pub realm_input: String,
    pub auth_busy: bool,
    pub realm_busy: bool,
    pub auth_user_hash: Option<String>,
    pub device_code: Option<DeviceCodePrompt>,
    pub realm_name: Option<String>,
    pub realm_address: Option<String>,
    pub session: Option<Arc<NetherNetSession>>,
    pub snapshot: SessionSnapshot,
    pub connection_state: TransportConnectionState,
    pub local_candidates: u64,
    pub remote_candidates: u64,
    pub last_candidate: Option<String>,
    pub error: Option<String>,
    logs: VecDeque<String>,
}

impl App {
    pub fn new(client_id: String) -> Self {
        Self {
            screen: Screen::Auth,
            client_id_input: client_id,
            realm_input: String::new(),
            auth_busy: false,
            realm_busy: false,
            auth_user_hash: None,
            device_code: None,
            realm_name: None,
            realm_address: None,
            session: None,
            snapshot: SessionSnapshot::default(),
            connection_state: TransportConnectionState::New,
            local_candidates: 0,
            remote_candidates: 0,
            last_candidate: None,
            error: None,
            logs: VecDeque::new(),
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        self.error = None;
        match self.screen {
            Screen::Auth => self.handle_auth_key(key.code),
            Screen::Realm => self.handle_realm_key(key.code),
            Screen::Session => match key.code {
                KeyCode::Esc => {
                    self.screen = Screen::Realm;
                    Action::None
                }
                KeyCode::Char('q') => Action::Quit,
                _ => Action::None,
            },
        }
    }

    fn handle_auth_key(&mut self, code: KeyCode) -> Action {
        if self.auth_busy {
            return Action::None;
        }
        match code {
            KeyCode::Enter if !self.client_id_input.trim().is_empty() => {
                self.auth_busy = true;
                Action::StartAuth(self.client_id_input.trim().to_owned())
            }
            KeyCode::Backspace => {
                self.client_id_input.pop();
                Action::None
            }
            KeyCode::Char(character) => {
                self.client_id_input.push(character);
                Action::None
            }
            KeyCode::Esc => Action::Quit,
            _ => Action::None,
        }
    }

    fn handle_realm_key(&mut self, code: KeyCode) -> Action {
        if self.realm_busy {
            return Action::None;
        }
        match code {
            KeyCode::Enter if !self.realm_input.trim().is_empty() => {
                self.realm_busy = true;
                Action::JoinRealm(self.realm_input.trim().to_owned())
            }
            KeyCode::Backspace => {
                self.realm_input.pop();
                Action::None
            }
            KeyCode::Char(character) => {
                self.realm_input.push(character);
                Action::None
            }
            KeyCode::Esc => {
                self.screen = Screen::Auth;
                Action::None
            }
            _ => Action::None,
        }
    }

    pub fn apply(&mut self, event: UiEvent) {
        match event {
            UiEvent::DeviceCode(prompt) => {
                self.device_code = Some(prompt);
                self.push_log("Microsoft device code received");
            }
            UiEvent::Authenticated { user_hash } => {
                self.auth_busy = false;
                self.auth_user_hash = Some(user_hash);
                self.device_code = None;
                self.screen = Screen::Realm;
                self.push_log("Xbox authentication complete");
            }
            UiEvent::RealmJoined(connection) => {
                let connection = *connection;
                self.realm_busy = false;
                self.realm_name = Some(connection.world.name);
                self.realm_address = Some(connection.join.address);
                self.screen = Screen::Session;
                self.push_log("Realm join metadata received");
            }
            UiEvent::SessionConnected(session) => {
                self.session = Some(session);
                self.push_log("NetherNet data channels connected");
            }
            UiEvent::Snapshot(snapshot) => self.snapshot = snapshot,
            UiEvent::Transport(event) => self.apply_transport(event),
            UiEvent::Log(message) => self.push_log(message),
            UiEvent::Error { stage, message } => {
                match stage {
                    UiStage::Auth => self.auth_busy = false,
                    UiStage::Realm => self.realm_busy = false,
                    UiStage::Session => {}
                }
                self.error = Some(message.clone());
                self.push_log(format!("error: {message}"));
            }
        }
    }

    fn apply_transport(&mut self, event: TransportEvent) {
        match event {
            TransportEvent::ConnectionState(state) => self.connection_state = state,
            TransportEvent::LocalIceCandidate(candidate) => {
                self.local_candidates = self.local_candidates.saturating_add(1);
                self.last_candidate = Some(candidate);
            }
            TransportEvent::RemoteIceCandidate(candidate) => {
                self.remote_candidates = self.remote_candidates.saturating_add(1);
                self.last_candidate = Some(candidate);
            }
            TransportEvent::ChannelOpened(reliability) => {
                self.push_log(format!("{reliability:?} channel opened"));
            }
            TransportEvent::ChannelClosed(reliability) => {
                self.push_log(format!("{reliability:?} channel closed"));
            }
            TransportEvent::Error(error) => self.push_log(format!("transport: {error}")),
            _ => {}
        }
    }

    pub fn session_state(&self) -> Option<SessionState> {
        self.session.as_ref().map(|session| session.state())
    }

    pub fn take_session(&mut self) -> Option<Arc<NetherNetSession>> {
        self.snapshot = SessionSnapshot::default();
        self.connection_state = TransportConnectionState::New;
        self.local_candidates = 0;
        self.remote_candidates = 0;
        self.last_candidate = None;
        self.session.take()
    }

    pub fn log_lines(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.logs.iter().map(String::as_str)
    }

    fn push_log(&mut self, message: impl Into<String>) {
        if self.logs.len() == MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(message.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_input_emits_start_action() {
        let mut app = App::new("client-id".to_owned());
        let action = app.handle_auth_key(KeyCode::Enter);
        assert!(matches!(action, Action::StartAuth(id) if id == "client-id"));
        assert!(app.auth_busy);
    }
}
