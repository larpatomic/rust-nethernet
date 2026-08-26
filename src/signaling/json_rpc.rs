//! Minecraft services JSON-RPC WebSocket signaling.

use std::{
    collections::VecDeque,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt, stream::SplitSink, stream::SplitStream};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{net::TcpStream, sync::Mutex};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{
        Message as WebSocketMessage,
        client::IntoClientRequest,
        http::{HeaderName, HeaderValue, header::AUTHORIZATION},
    },
};
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::{IceServer, NetherNetError, Result};

use super::{Message, MessageKind, SignalingChannel};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
type SocketSink = SplitSink<Socket, WebSocketMessage>;
type SocketStream = SplitStream<Socket>;

const MAX_RPC_MESSAGE: usize = 512 * 1024;
const MAX_BUFFERED_CANDIDATES: usize = 128;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(2);

/// TURN/STUN configuration returned by `Signaling_TurnAuth_v1_0`.
#[derive(Clone, Eq, PartialEq)]
pub struct JsonRpcCredentials {
    ice_servers: Vec<IceServer>,
}

impl JsonRpcCredentials {
    pub fn ice_servers(&self) -> &[IceServer] {
        &self.ice_servers
    }
}

impl std::fmt::Debug for JsonRpcCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JsonRpcCredentials")
            .field("ice_servers", &self.ice_servers)
            .finish()
    }
}

enum RpcEvent {
    Credentials(JsonRpcCredentials),
    Signal(Message),
    Ignore,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct IncomingMessage {
    from: Value,
    id: Value,
    message: String,
}

/// JSON-RPC signaling used by current Minecraft services deployments.
pub struct JsonRpcSignaling {
    sink: Arc<Mutex<SocketSink>>,
    stream: Mutex<SocketStream>,
    receive_lock: Mutex<()>,
    pending: Mutex<VecDeque<Message>>,
    outbound_lock: Mutex<()>,
    buffered_candidates: Mutex<Vec<Message>>,
    negotiation_ready: AtomicBool,
    candidate_count: AtomicU64,
    local_network_id: String,
    remote_network_id: String,
    cancellation: CancellationToken,
}

impl JsonRpcSignaling {
    /// Connects without storing the sensitive `MCToken` authorization value.
    pub async fn connect(
        mut endpoint: Url,
        authorization: &str,
        local_network_id: &str,
        remote_network_id: &str,
        timeout: Duration,
    ) -> Result<Self> {
        if local_network_id.trim().is_empty() || remote_network_id.trim().is_empty() {
            return Err(NetherNetError::Signaling(
                "JSON-RPC local and remote network IDs cannot be empty".to_owned(),
            ));
        }
        if authorization.trim().is_empty() {
            return Err(NetherNetError::Authentication(
                "JSON-RPC signaling authorization cannot be empty".to_owned(),
            ));
        }
        normalize_websocket_scheme(&mut endpoint)?;
        let mut request = endpoint.as_str().into_client_request()?;
        request.headers_mut().insert(
            AUTHORIZATION,
            HeaderValue::from_str(authorization).map_err(|error| {
                NetherNetError::Authentication(format!(
                    "invalid JSON-RPC signaling authorization: {error}"
                ))
            })?,
        );
        request.headers_mut().insert(
            HeaderName::from_static("session-id"),
            HeaderValue::from_str(local_network_id).map_err(|error| {
                NetherNetError::Signaling(format!("invalid signaling session ID: {error}"))
            })?,
        );
        request.headers_mut().insert(
            HeaderName::from_static("request-id"),
            HeaderValue::from_str(&Uuid::new_v4().to_string()).map_err(|error| {
                NetherNetError::Signaling(format!("invalid signaling request ID: {error}"))
            })?,
        );

        let (socket, _) = tokio::time::timeout(timeout, connect_async(request))
            .await
            .map_err(|_| NetherNetError::Timeout(timeout))??;
        let (sink, stream) = socket.split();
        let signaling = Self {
            sink: Arc::new(Mutex::new(sink)),
            stream: Mutex::new(stream),
            receive_lock: Mutex::new(()),
            pending: Mutex::new(VecDeque::new()),
            outbound_lock: Mutex::new(()),
            buffered_candidates: Mutex::new(Vec::new()),
            negotiation_ready: AtomicBool::new(false),
            candidate_count: AtomicU64::new(0),
            local_network_id: local_network_id.to_owned(),
            remote_network_id: remote_network_id.to_owned(),
            cancellation: CancellationToken::new(),
        };
        signaling
            .send_request("Signaling_TurnAuth_v1_0", json!({}))
            .await?;
        signaling.spawn_heartbeat();
        Ok(signaling)
    }

    /// Waits for short-lived ICE credentials before WebRTC allocation.
    pub async fn receive_credentials(&self, timeout: Duration) -> Result<JsonRpcCredentials> {
        tokio::time::timeout(timeout, async {
            let _guard = self.receive_lock.lock().await;
            loop {
                match self.next_event().await? {
                    Some(RpcEvent::Credentials(credentials)) => return Ok(credentials),
                    Some(RpcEvent::Signal(message)) => {
                        self.pending.lock().await.push_front(message);
                    }
                    Some(RpcEvent::Ignore) => {}
                    None => return Err(NetherNetError::SessionClosed),
                }
            }
        })
        .await
        .map_err(|_| NetherNetError::Timeout(timeout))?
    }

    fn spawn_heartbeat(&self) {
        let sink = self.sink.clone();
        let cancellation = self.cancellation.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    () = cancellation.cancelled() => break,
                    _ = interval.tick() => {
                        let request = json!({
                            "params": {},
                            "jsonrpc": "2.0",
                            "method": "System_Ping_v1_0",
                            "id": Uuid::new_v4().to_string(),
                        });
                        if send_value(&sink, request).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }

    async fn send_request(&self, method: &str, params: Value) -> Result<()> {
        self.send_value(json!({
            "params": params,
            "jsonrpc": "2.0",
            "method": method,
            "id": Uuid::new_v4().to_string(),
        }))
        .await
    }

    async fn send_value(&self, value: Value) -> Result<()> {
        send_value(&self.sink, value).await
    }

    async fn send_signal_value(&self, message: Message) -> Result<()> {
        let message = self.add_candidate_cost(message);
        let inner = serde_json::to_string(&json!({
            "params": {
                "netherNetId": self.local_network_id,
                "message": message.to_wire(),
            },
            "jsonrpc": "2.0",
            "method": "Signaling_WebRtc_v1_0",
        }))?;
        self.send_request(
            "Signaling_SendClientMessage_v1_0",
            json!({
                "messageId": Uuid::new_v4().to_string(),
                "toPlayerId": self.remote_network_id,
                "message": inner,
            }),
        )
        .await
    }

    fn add_candidate_cost(&self, message: Message) -> Message {
        let Message::Candidate {
            connection_id,
            mut candidate,
        } = message
        else {
            return message;
        };
        if !candidate.contains(" network-cost ") {
            let position = self.candidate_count.fetch_add(1, Ordering::Relaxed);
            let cost = if position == 0 { 50 } else { 10 };
            let _ = write!(candidate, " network-cost {cost}");
        }
        Message::Candidate {
            connection_id,
            candidate,
        }
    }

    async fn mark_ready_and_flush(&self) -> Result<()> {
        let _guard = self.outbound_lock.lock().await;
        self.negotiation_ready.store(true, Ordering::Release);
        let candidates = std::mem::take(&mut *self.buffered_candidates.lock().await);
        for candidate in candidates {
            self.send_signal_value(candidate).await?;
        }
        Ok(())
    }

    async fn next_event(&self) -> Result<Option<RpcEvent>> {
        loop {
            let next = self.stream.lock().await.next().await;
            let Some(frame) = next else {
                return Ok(None);
            };
            let text = match frame? {
                WebSocketMessage::Text(text) => text.to_string(),
                WebSocketMessage::Binary(binary) => {
                    String::from_utf8(binary.to_vec()).map_err(|error| {
                        NetherNetError::Signaling(format!(
                            "JSON-RPC signaling frame is not UTF-8: {error}"
                        ))
                    })?
                }
                WebSocketMessage::Ping(payload) => {
                    self.sink
                        .lock()
                        .await
                        .send(WebSocketMessage::Pong(payload))
                        .await?;
                    continue;
                }
                WebSocketMessage::Pong(_) | WebSocketMessage::Frame(_) => continue,
                WebSocketMessage::Close(_) => return Ok(None),
            };
            if let Some(event) = self.handle_text(&text).await? {
                return Ok(Some(event));
            }
        }
    }

    async fn handle_text(&self, text: &str) -> Result<Option<RpcEvent>> {
        if text.len() > MAX_RPC_MESSAGE {
            return Err(NetherNetError::Signaling(
                "JSON-RPC signaling message exceeds the configured maximum".to_owned(),
            ));
        }
        let value: Value = serde_json::from_str(text)?;
        if let Some(error) = value.get("error") {
            return Err(NetherNetError::Signaling(format!(
                "JSON-RPC signaling server returned {}",
                compact_error(error)
            )));
        }
        if let Some(servers) = value
            .get("result")
            .and_then(|result| result.get("TurnAuthServers"))
        {
            return Ok(Some(RpcEvent::Credentials(parse_turn_servers(servers)?)));
        }

        match value.get("method").and_then(Value::as_str) {
            Some("Signaling_ReceiveMessage_v1_0") => self.handle_incoming(&value).await,
            Some("System_Pong_v1_0" | "System_Ping_v1_0") => {
                if let Some(id) = value.get("id") {
                    self.send_value(json!({
                        "id": id,
                        "result": null,
                        "jsonrpc": "2.0",
                    }))
                    .await?;
                }
                Ok(Some(RpcEvent::Ignore))
            }
            _ => Ok(Some(RpcEvent::Ignore)),
        }
    }

    async fn handle_incoming(&self, value: &Value) -> Result<Option<RpcEvent>> {
        if let Some(id) = value.get("id") {
            self.send_value(json!({ "id": id, "result": null, "jsonrpc": "2.0" }))
                .await?;
        }
        let incoming: Vec<IncomingMessage> =
            serde_json::from_value(value.get("params").cloned().unwrap_or(Value::Null))?;
        let mut signals = VecDeque::new();
        for item in incoming {
            self.send_delivery_notification(&item.from, &item.id)
                .await?;
            let sender = rpc_id_string(&item.from)?;
            if sender != self.remote_network_id {
                tracing::debug!(%sender, "ignoring JSON-RPC signal from another peer");
                continue;
            }
            if let Some(signal) = decode_nested_signal(&item.message)? {
                signals.push_back(signal);
            }
        }
        let first = signals.pop_front();
        self.pending.lock().await.extend(signals);
        if first
            .as_ref()
            .is_some_and(|message| message.kind() == MessageKind::Answer)
        {
            self.mark_ready_and_flush().await?;
        }
        Ok(first.map(RpcEvent::Signal).or(Some(RpcEvent::Ignore)))
    }

    async fn send_delivery_notification(&self, peer: &Value, delivered_id: &Value) -> Result<()> {
        let inner = serde_json::to_string(&json!({
            "params": { "messageId": delivered_id },
            "jsonrpc": "2.0",
            "method": "Signaling_DeliveryNotification_V1_0",
        }))?;
        self.send_request(
            "Signaling_SendClientMessage_v1_0",
            json!({
                "toPlayerId": peer,
                "messageId": Uuid::new_v4().to_string(),
                "message": inner,
            }),
        )
        .await
    }
}

#[async_trait]
impl SignalingChannel for JsonRpcSignaling {
    async fn send(&self, message: Message) -> Result<()> {
        let _guard = self.outbound_lock.lock().await;
        if message.kind() == MessageKind::Candidate
            && !self.negotiation_ready.load(Ordering::Acquire)
        {
            let mut candidates = self.buffered_candidates.lock().await;
            if candidates.len() == MAX_BUFFERED_CANDIDATES {
                return Err(NetherNetError::Signaling(
                    "too many ICE candidates buffered before SDP answer".to_owned(),
                ));
            }
            candidates.push(message);
            return Ok(());
        }
        let answer = message.kind() == MessageKind::Answer;
        self.send_signal_value(message).await?;
        if answer {
            self.negotiation_ready.store(true, Ordering::Release);
            let candidates = std::mem::take(&mut *self.buffered_candidates.lock().await);
            for candidate in candidates {
                self.send_signal_value(candidate).await?;
            }
        }
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Message>> {
        let _guard = self.receive_lock.lock().await;
        if let Some(message) = self.pending.lock().await.pop_front() {
            return Ok(Some(message));
        }
        loop {
            match self.next_event().await? {
                Some(RpcEvent::Signal(message)) => return Ok(Some(message)),
                Some(RpcEvent::Credentials(_) | RpcEvent::Ignore) => {}
                None => return Ok(None),
            }
        }
    }

    async fn close(&self) -> Result<()> {
        self.cancellation.cancel();
        self.sink.lock().await.close().await?;
        Ok(())
    }
}

impl Drop for JsonRpcSignaling {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

async fn send_value(sink: &Mutex<SocketSink>, value: Value) -> Result<()> {
    let encoded = serde_json::to_string(&value)?;
    if encoded.len() > MAX_RPC_MESSAGE {
        return Err(NetherNetError::Signaling(
            "outgoing JSON-RPC message exceeds the configured maximum".to_owned(),
        ));
    }
    sink.lock()
        .await
        .send(WebSocketMessage::Text(encoded.into()))
        .await?;
    Ok(())
}

fn decode_nested_signal(value: &str) -> Result<Option<Message>> {
    let signal = if value.trim_start().starts_with('{') {
        let nested: Value = serde_json::from_str(value)?;
        match nested.get("method").and_then(Value::as_str) {
            Some("Signaling_WebRtc_v1_0") => nested
                .get("params")
                .and_then(|params| params.get("message"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    NetherNetError::Signaling(
                        "nested WebRTC signal omitted params.message".to_owned(),
                    )
                })?
                .to_owned(),
            Some(_) | None => return Ok(None),
        }
    } else {
        value.to_owned()
    };
    Message::from_wire(&signal, MAX_RPC_MESSAGE).map(Some)
}

fn parse_turn_servers(value: &Value) -> Result<JsonRpcCredentials> {
    let servers = value
        .as_array()
        .ok_or_else(|| NetherNetError::Signaling("TurnAuthServers is not an array".to_owned()))?;
    let mut ice_servers = Vec::new();
    for server in servers {
        let urls = server
            .get("Urls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(normalize_ice_url)
            .collect::<Vec<_>>();
        if urls.is_empty() {
            continue;
        }
        let username = server
            .get("Username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let credential = server
            .get("Password")
            .or_else(|| server.get("Credential"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        ice_servers.push(IceServer {
            urls,
            username,
            credential,
        });
    }
    if ice_servers.is_empty() {
        return Err(NetherNetError::Signaling(
            "TURN authentication returned no usable ICE servers".to_owned(),
        ));
    }
    Ok(JsonRpcCredentials { ice_servers })
}

fn normalize_ice_url(value: &str) -> String {
    for scheme in ["stun", "stuns", "turn", "turns"] {
        let prefix = format!("{scheme}://");
        if let Some(rest) = value.strip_prefix(&prefix) {
            return format!("{scheme}:{rest}");
        }
    }
    value.to_owned()
}

fn normalize_websocket_scheme(endpoint: &mut Url) -> Result<()> {
    let target = match endpoint.scheme() {
        "https" => Some("wss"),
        "http" => Some("ws"),
        "wss" | "ws" => None,
        scheme => {
            return Err(NetherNetError::Signaling(format!(
                "unsupported JSON-RPC signaling URL scheme {scheme:?}"
            )));
        }
    };
    if let Some(target) = target {
        endpoint.set_scheme(target).map_err(|()| {
            NetherNetError::Signaling("could not normalize signaling URL scheme".to_owned())
        })?;
    }
    Ok(())
}

fn compact_error(error: &Value) -> String {
    let code = error.get("code").and_then(Value::as_i64);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown error");
    code.map_or_else(|| message.to_owned(), |code| format!("{code}: {message}"))
}

fn rpc_id_string(value: &Value) -> Result<String> {
    match value {
        Value::String(value) => Ok(value.clone()),
        Value::Number(value) => Ok(value.to_string()),
        _ => Err(NetherNetError::Signaling(
            "JSON-RPC peer ID is neither a string nor a number".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;
    use tokio_tungstenite::{
        accept_hdr_async,
        tungstenite::handshake::server::{Request, Response},
    };

    use super::*;

    #[test]
    fn nested_webrtc_signal_decodes() {
        let nested = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": "Signaling_WebRtc_v1_0",
            "params": {
                "netherNetId": "123",
                "message": "CONNECTRESPONSE 42 v=0\r\n"
            }
        }))
        .unwrap();
        assert!(matches!(
            decode_nested_signal(&nested).unwrap(),
            Some(Message::Answer {
                connection_id: 42,
                ..
            })
        ));
    }

    #[test]
    fn turn_servers_normalize_urls_and_redact_passwords() {
        let credentials = parse_turn_servers(&json!([{
            "Urls": ["turn://relay.example:3478?transport=udp"],
            "Username": "user",
            "Password": "secret"
        }]))
        .unwrap();
        assert_eq!(
            credentials.ice_servers()[0].urls,
            ["turn:relay.example:3478?transport=udp"]
        );
        assert!(!format!("{credentials:?}").contains("secret"));
    }

    #[test]
    fn http_signaling_urls_become_websocket_urls() {
        let mut endpoint =
            Url::parse("https://signal.franchise.minecraft-services.net/ws/v1.0/messaging/connect")
                .unwrap();
        normalize_websocket_scheme(&mut endpoint).unwrap();
        assert_eq!(endpoint.scheme(), "wss");
    }

    #[test]
    fn json_rpc_signaling_is_send_sync_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<JsonRpcSignaling>();
    }

    #[tokio::test]
    #[allow(clippy::result_large_err)]
    async fn websocket_handshake_turn_auth_and_signal_envelope_work() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let callback = |request: &Request, response: Response| {
                assert_eq!(request.uri().path(), "/ws/v1.0/messaging/connect");
                assert_eq!(request.headers()["authorization"], "MCToken sample");
                assert_eq!(request.headers()["session-id"], "1001");
                assert!(request.headers().contains_key("request-id"));
                Ok(response)
            };
            let mut socket = accept_hdr_async(stream, callback).await.unwrap();
            let request = socket.next().await.unwrap().unwrap().into_text().unwrap();
            let request: Value = serde_json::from_str(&request).unwrap();
            assert_eq!(request["method"], "Signaling_TurnAuth_v1_0");
            socket
                .send(WebSocketMessage::Text(
                    serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "result": {
                            "TurnAuthServers": [{
                                "Urls": ["turn://relay.example:3478?transport=udp"],
                                "Username": "turn-user",
                                "Password": "turn-secret"
                            }]
                        }
                    }))
                    .unwrap()
                    .into(),
                ))
                .await
                .unwrap();

            let signal = socket.next().await.unwrap().unwrap().into_text().unwrap();
            let signal: Value = serde_json::from_str(&signal).unwrap();
            assert_eq!(signal["method"], "Signaling_SendClientMessage_v1_0");
            assert_eq!(signal["params"]["toPlayerId"], "2002");
            let nested: Value =
                serde_json::from_str(signal["params"]["message"].as_str().unwrap()).unwrap();
            assert_eq!(nested["method"], "Signaling_WebRtc_v1_0");
            assert_eq!(nested["params"]["netherNetId"], "1001");
            assert_eq!(nested["params"]["message"], "CONNECTREQUEST 42 v=0\r\n");
        });

        let endpoint = Url::parse(&format!("ws://{address}/ws/v1.0/messaging/connect")).unwrap();
        let signaling = JsonRpcSignaling::connect(
            endpoint,
            "MCToken sample",
            "1001",
            "2002",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let credentials = signaling
            .receive_credentials(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(credentials.ice_servers()[0].username, "turn-user");
        signaling
            .send(Message::Offer {
                connection_id: 42,
                sdp: "v=0\r\n".to_owned(),
            })
            .await
            .unwrap();
        server.await.unwrap();
        signaling.close().await.unwrap();
    }
}
