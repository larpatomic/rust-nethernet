//! Xbox multiplayer WebSocket signaling relay.

use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt, stream::SplitSink, stream::SplitStream};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, sync::Mutex};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{
        Message as WebSocketMessage,
        client::IntoClientRequest,
        http::{HeaderValue, header::AUTHORIZATION},
    },
};
use url::Url;

use crate::{IceServer, NetherNetError, Result};

use super::{Message, SignalingChannel};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type SocketSink = SplitSink<Socket, WebSocketMessage>;
type SocketStream = SplitStream<Socket>;

const SIGNAL_TYPE: u8 = 1;
const CREDENTIALS_TYPE: u8 = 2;
const MAX_RELAY_MESSAGE: usize = 512 * 1024;

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct RelayEnvelope {
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(rename = "Type")]
    message_type: u8,
}

/// Short-lived TURN credential returned by Minecraft's signaling relay.
#[derive(Clone, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RelayCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for RelayCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RelayCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

impl RelayCredentials {
    pub fn ice_servers(&self) -> Vec<IceServer> {
        [
            "stun:relay.communication.microsoft.com:3478",
            "turn:relay.communication.microsoft.com:3478",
        ]
        .into_iter()
        .map(|url| IceServer {
            urls: vec![url.to_owned()],
            username: self.username.clone(),
            credential: self.password.clone(),
        })
        .collect()
    }
}

enum RelayEvent {
    Signal(Message),
    Credentials(RelayCredentials),
}

/// Thread-safe signaling channel backed by the Minecraft Xbox relay.
pub struct WebSocketSignaling {
    sink: Mutex<SocketSink>,
    stream: Mutex<SocketStream>,
    remote_network_id: String,
}

impl WebSocketSignaling {
    /// Builds the legacy signaling URL for the caller's local network ID.
    pub fn endpoint(base: &Url, local_network_id: &str) -> Result<Url> {
        if local_network_id.is_empty()
            || !local_network_id.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(NetherNetError::Signaling(
                "local WebRTC network ID must contain decimal digits".to_owned(),
            ));
        }
        let mut endpoint = base.clone();
        endpoint.set_path(&format!("/ws/v1.0/signaling/{local_network_id}"));
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        Ok(endpoint)
    }

    /// Connects without retaining the sensitive authorization token.
    pub async fn connect(
        endpoint: Url,
        authorization: &str,
        remote_network_id: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self> {
        let remote_network_id = remote_network_id.into();
        if remote_network_id.is_empty() {
            return Err(NetherNetError::Signaling(
                "remote WebRTC network ID cannot be empty".to_owned(),
            ));
        }
        let mut request = endpoint.as_str().into_client_request()?;
        let authorization = HeaderValue::from_str(authorization).map_err(|error| {
            NetherNetError::Authentication(format!("invalid signaling authorization: {error}"))
        })?;
        request.headers_mut().insert(AUTHORIZATION, authorization);

        let (socket, _) = tokio::time::timeout(timeout, connect_async(request))
            .await
            .map_err(|_| NetherNetError::Timeout(timeout))??;
        let (sink, stream) = socket.split();
        Ok(Self {
            sink: Mutex::new(sink),
            stream: Mutex::new(stream),
            remote_network_id,
        })
    }

    /// Waits for the relay's STUN/TURN credentials before WebRTC allocation.
    pub async fn receive_credentials(&self, timeout: Duration) -> Result<RelayCredentials> {
        tokio::time::timeout(timeout, async {
            match self.next_event().await? {
                Some(RelayEvent::Credentials(credentials)) => Ok(credentials),
                Some(RelayEvent::Signal(_)) => Err(NetherNetError::Signaling(
                    "received a peer signal before relay credentials".to_owned(),
                )),
                None => Err(NetherNetError::SessionClosed),
            }
        })
        .await
        .map_err(|_| NetherNetError::Timeout(timeout))?
    }

    async fn next_event(&self) -> Result<Option<RelayEvent>> {
        loop {
            let next = self.stream.lock().await.next().await;
            let Some(message) = next else {
                return Ok(None);
            };
            match message? {
                WebSocketMessage::Text(text) => return Self::decode_event(text.as_str()).map(Some),
                WebSocketMessage::Binary(binary) => {
                    let text = std::str::from_utf8(&binary).map_err(|error| {
                        NetherNetError::Signaling(format!(
                            "binary relay message is not UTF-8: {error}"
                        ))
                    })?;
                    return Self::decode_event(text).map(Some);
                }
                WebSocketMessage::Ping(payload) => {
                    self.sink
                        .lock()
                        .await
                        .send(WebSocketMessage::Pong(payload))
                        .await?;
                }
                WebSocketMessage::Pong(_) | WebSocketMessage::Frame(_) => {}
                WebSocketMessage::Close(_) => return Ok(None),
            }
        }
    }

    fn decode_event(text: &str) -> Result<RelayEvent> {
        if text.len() > MAX_RELAY_MESSAGE {
            return Err(NetherNetError::Signaling(
                "relay message exceeds the configured maximum".to_owned(),
            ));
        }
        let envelope: RelayEnvelope = serde_json::from_str(text)?;
        match envelope.message_type {
            SIGNAL_TYPE => Ok(RelayEvent::Signal(Message::from_wire(
                &envelope.message,
                MAX_RELAY_MESSAGE,
            )?)),
            CREDENTIALS_TYPE => Ok(RelayEvent::Credentials(serde_json::from_str(
                &envelope.message,
            )?)),
            other => Err(NetherNetError::Signaling(format!(
                "unknown signaling relay message type {other}"
            ))),
        }
    }
}

#[async_trait]
impl SignalingChannel for WebSocketSignaling {
    async fn send(&self, message: Message) -> Result<()> {
        let envelope = RelayEnvelope {
            message: message.to_wire(),
            to: Some(self.remote_network_id.clone()),
            message_type: SIGNAL_TYPE,
        };
        let encoded = serde_json::to_string(&envelope)?;
        if encoded.len() > MAX_RELAY_MESSAGE {
            return Err(NetherNetError::Signaling(
                "outgoing relay message exceeds the configured maximum".to_owned(),
            ));
        }
        self.sink
            .lock()
            .await
            .send(WebSocketMessage::Text(encoded.into()))
            .await?;
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Message>> {
        loop {
            match self.next_event().await? {
                Some(RelayEvent::Signal(message)) => return Ok(Some(message)),
                Some(RelayEvent::Credentials(_)) => {
                    tracing::debug!("ignoring duplicate signaling relay credentials");
                }
                None => return Ok(None),
            }
        }
    }

    async fn close(&self) -> Result<()> {
        self.sink.lock().await.close().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_signal_envelope_decodes() {
        let event = WebSocketSignaling::decode_event(
            r#"{"Message":"CANDIDATEADD 42 candidate:x 1 udp 1 127.0.0.1 9 typ host","Type":1}"#,
        )
        .unwrap();
        assert!(matches!(
            event,
            RelayEvent::Signal(Message::Candidate {
                connection_id: 42,
                ..
            })
        ));
    }

    #[test]
    fn relay_credentials_decode_to_stun_and_turn() {
        let event = WebSocketSignaling::decode_event(
            r#"{"Message":"{\"Username\":\"user\",\"Password\":\"pass\"}","Type":2}"#,
        )
        .unwrap();
        let RelayEvent::Credentials(credentials) = event else {
            panic!("expected relay credentials");
        };
        assert_eq!(credentials.ice_servers().len(), 2);
    }

    #[test]
    fn endpoint_uses_local_network_id() {
        let base = Url::parse("wss://signal.franchise.minecraft-services.net/").unwrap();
        let endpoint = WebSocketSignaling::endpoint(&base, "123456").unwrap();
        assert_eq!(
            endpoint.as_str(),
            "wss://signal.franchise.minecraft-services.net/ws/v1.0/signaling/123456"
        );
    }
}
