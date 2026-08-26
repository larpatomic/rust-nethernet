//! Managed WebRTC peer connection with `NetherNet`'s two data channels.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use rand::Rng;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock, broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit},
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
        RTCIceCandidateInit, RTCIceServer, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
        RTCSessionDescription, StatsSelector,
    },
};

use crate::{
    IceServer, NetherNetConfig, NetherNetError, Result,
    signaling::{Message, SignalingChannel, sdp},
};

/// Channel label used by Minecraft for ordered, reliable packets.
pub const RELIABLE_CHANNEL_LABEL: &str = "ReliableDataChannel";
/// Channel label used by Minecraft for unordered, non-retransmitted packets.
pub const UNRELIABLE_CHANNEL_LABEL: &str = "UnreliableDataChannel";

const DATA_CHANNEL_QUEUE: usize = 1_024;
const LOCAL_CANDIDATE_QUEUE: usize = 128;
const EVENT_QUEUE: usize = 256;

/// Delivery characteristics of a `NetherNet` packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ChannelReliability {
    Reliable,
    Unreliable,
}

impl ChannelReliability {
    const fn label(self) -> &'static str {
        match self {
            Self::Reliable => RELIABLE_CHANNEL_LABEL,
            Self::Unreliable => UNRELIABLE_CHANNEL_LABEL,
        }
    }
}

/// One complete SCTP message received from a data channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChannelPacket {
    pub reliability: ChannelReliability,
    pub payload: Bytes,
}

/// Public connection state independent of `webrtc-rs` internals.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransportConnectionState {
    #[default]
    New,
    Connecting,
    Connected,
    Disconnected,
    Failed,
    Closed,
}

/// Observable transport events used by sessions and the terminal monitor.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum TransportEvent {
    ConnectionState(TransportConnectionState),
    LocalIceCandidate(String),
    RemoteIceCandidate(String),
    ChannelOpened(ChannelReliability),
    ChannelClosed(ChannelReliability),
    PacketReceived {
        reliability: ChannelReliability,
        bytes: usize,
    },
    Error(String),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Readiness {
    connection: TransportConnectionState,
    reliable_open: bool,
    unreliable_open: bool,
}

impl Readiness {
    const fn is_ready(self) -> bool {
        matches!(self.connection, TransportConnectionState::Connected)
            && self.reliable_open
            && self.unreliable_open
    }

    const fn is_terminal(self) -> bool {
        matches!(
            self.connection,
            TransportConnectionState::Failed | TransportConnectionState::Closed
        )
    }
}

#[derive(Default)]
struct Channels {
    reliable: Option<Arc<dyn DataChannel>>,
    unreliable: Option<Arc<dyn DataChannel>>,
}

struct SharedState {
    channels: RwLock<Channels>,
    inbound_tx: mpsc::Sender<ChannelPacket>,
    readiness_tx: watch::Sender<Readiness>,
    event_tx: broadcast::Sender<TransportEvent>,
}

impl SharedState {
    async fn attach(
        self: &Arc<Self>,
        channel: Arc<dyn DataChannel>,
        locally_created: bool,
    ) -> Result<()> {
        let label = channel
            .label()
            .await
            .map_err(|error| transport_error("read data-channel label", error))?;
        let reliability = match label.as_str() {
            RELIABLE_CHANNEL_LABEL => ChannelReliability::Reliable,
            UNRELIABLE_CHANNEL_LABEL => ChannelReliability::Unreliable,
            _ => {
                tracing::debug!(label, "ignoring unknown WebRTC data channel");
                return Ok(());
            }
        };

        let ordered = channel
            .ordered()
            .await
            .map_err(|error| transport_error("read data-channel ordering", error))?;
        let max_retransmits = channel
            .max_retransmits()
            .await
            .map_err(|error| transport_error("read data-channel retransmits", error))?;
        let max_packet_life_time = channel
            .max_packet_life_time()
            .await
            .map_err(|error| transport_error("read data-channel lifetime", error))?;
        tracing::debug!(
            label,
            ordered,
            ?max_retransmits,
            ?max_packet_life_time,
            "attaching WebRTC data channel"
        );
        validate_channel_settings(
            reliability,
            ordered,
            max_retransmits,
            max_packet_life_time,
            locally_created,
        )?;

        {
            let mut channels = self.channels.write().await;
            match reliability {
                ChannelReliability::Reliable => channels.reliable = Some(channel.clone()),
                ChannelReliability::Unreliable => channels.unreliable = Some(channel.clone()),
            }
        }

        let state = self.clone();
        tokio::spawn(async move {
            while let Some(event) = channel.poll().await {
                match event {
                    DataChannelEvent::OnOpen => state.set_channel_open(reliability, true),
                    DataChannelEvent::OnMessage(message) => {
                        if message.is_string {
                            let _ = state.event_tx.send(TransportEvent::Error(format!(
                                "{} delivered an unexpected text message",
                                reliability.label()
                            )));
                            continue;
                        }
                        let payload = message.data.freeze();
                        let length = payload.len();
                        if state
                            .inbound_tx
                            .send(ChannelPacket {
                                reliability,
                                payload,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = state.event_tx.send(TransportEvent::PacketReceived {
                            reliability,
                            bytes: length,
                        });
                    }
                    DataChannelEvent::OnError => {
                        let _ = state.event_tx.send(TransportEvent::Error(format!(
                            "{} reported an error",
                            reliability.label()
                        )));
                    }
                    DataChannelEvent::OnClosing | DataChannelEvent::OnClose => {
                        state.set_channel_open(reliability, false);
                        break;
                    }
                    DataChannelEvent::OnBufferedAmountLow
                    | DataChannelEvent::OnBufferedAmountHigh => {}
                }
            }
            state.set_channel_open(reliability, false);
        });
        Ok(())
    }

    fn set_channel_open(&self, reliability: ChannelReliability, open: bool) {
        self.readiness_tx
            .send_modify(|readiness| match reliability {
                ChannelReliability::Reliable => readiness.reliable_open = open,
                ChannelReliability::Unreliable => readiness.unreliable_open = open,
            });
        let event = if open {
            TransportEvent::ChannelOpened(reliability)
        } else {
            TransportEvent::ChannelClosed(reliability)
        };
        let _ = self.event_tx.send(event);
    }

    fn set_connection_state(&self, state: TransportConnectionState) {
        self.readiness_tx
            .send_modify(|readiness| readiness.connection = state);
        let _ = self.event_tx.send(TransportEvent::ConnectionState(state));
    }

    fn fail(&self, error: impl Into<String>) {
        let error = error.into();
        tracing::warn!(%error, "WebRTC transport task failed");
        let _ = self.event_tx.send(TransportEvent::Error(error));
        if !self.readiness_tx.borrow().is_ready() {
            self.set_connection_state(TransportConnectionState::Failed);
        }
    }
}

fn validate_channel_settings(
    reliability: ChannelReliability,
    ordered: bool,
    max_retransmits: Option<u16>,
    max_packet_life_time: Option<u16>,
    locally_created: bool,
) -> Result<()> {
    if reliability == ChannelReliability::Reliable
        && (!ordered || max_retransmits.is_some() || max_packet_life_time.is_some())
    {
        return Err(NetherNetError::Protocol(
            "ReliableDataChannel is not ordered and fully reliable".to_owned(),
        ));
    }

    // rtc 0.20 exposes `None` for both partial-reliability fields on remotely
    // accepted DCEP channels. The unordered bit is preserved, so validate every
    // field locally and the strongest observable property for remote channels.
    if reliability == ChannelReliability::Unreliable
        && (ordered
            || max_packet_life_time.is_some()
            || (locally_created && max_retransmits != Some(0)))
    {
        return Err(NetherNetError::Protocol(
            "UnreliableDataChannel must be unordered with zero retransmits".to_owned(),
        ));
    }
    Ok(())
}

struct Handler {
    state: Arc<SharedState>,
    candidate_tx: mpsc::Sender<String>,
}

#[async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        match event.candidate.to_json() {
            Ok(candidate) => {
                let wire = candidate.candidate;
                let _ = self
                    .state
                    .event_tx
                    .send(TransportEvent::LocalIceCandidate(wire.clone()));
                if self.candidate_tx.try_send(wire).is_err() {
                    self.state.fail("local ICE candidate queue is full");
                }
            }
            Err(error) => self
                .state
                .fail(format!("failed to serialize local ICE candidate: {error}")),
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        self.state.set_connection_state(match state {
            RTCPeerConnectionState::Unspecified | RTCPeerConnectionState::New => {
                TransportConnectionState::New
            }
            RTCPeerConnectionState::Connecting => TransportConnectionState::Connecting,
            RTCPeerConnectionState::Connected => TransportConnectionState::Connected,
            RTCPeerConnectionState::Disconnected => TransportConnectionState::Disconnected,
            RTCPeerConnectionState::Failed => TransportConnectionState::Failed,
            RTCPeerConnectionState::Closed => TransportConnectionState::Closed,
        });
    }

    async fn on_data_channel(&self, channel: Arc<dyn DataChannel>) {
        if let Err(error) = self.state.attach(channel, false).await {
            self.state.fail(error.to_string());
        }
    }
}

/// A fully negotiated WebRTC transport for a single `NetherNet` peer.
pub struct WebRtcTransport {
    peer_connection: Arc<dyn PeerConnection>,
    state: Arc<SharedState>,
    inbound_rx: Mutex<mpsc::Receiver<ChannelPacket>>,
    cancellation: CancellationToken,
    closed: AtomicBool,
    connection_id: u64,
}

impl WebRtcTransport {
    /// Creates an offer, exchanges trickle ICE through `signaling`, and waits
    /// for both Minecraft data channels to open.
    #[tracing::instrument(skip(config, signaling), fields(connection_id))]
    pub async fn dial(
        config: &NetherNetConfig,
        signaling: Arc<dyn SignalingChannel>,
    ) -> Result<Self> {
        config.validate()?;
        let connection_id = rand::rng().random::<u64>();
        tracing::Span::current().record("connection_id", connection_id);
        let (transport, candidate_rx) = Box::pin(Self::build(config, connection_id)).await?;

        let reliable = transport
            .peer_connection
            .create_data_channel(RELIABLE_CHANNEL_LABEL, Some(RTCDataChannelInit::default()))
            .await
            .map_err(|error| transport_error("create reliable data channel", error))?;
        transport.state.attach(reliable, true).await?;

        let unreliable = transport
            .peer_connection
            .create_data_channel(
                UNRELIABLE_CHANNEL_LABEL,
                Some(RTCDataChannelInit {
                    ordered: false,
                    max_retransmits: Some(0),
                    ..Default::default()
                }),
            )
            .await
            .map_err(|error| transport_error("create unreliable data channel", error))?;
        transport.state.attach(unreliable, true).await?;

        let offer = transport
            .peer_connection
            .create_offer(None)
            .await
            .map_err(|error| transport_error("create SDP offer", error))?;
        transport
            .peer_connection
            .set_local_description(offer.clone())
            .await
            .map_err(|error| transport_error("set local SDP offer", error))?;
        let offer_sdp = sdp::normalize_bedrock_offer(&offer.sdp, connection_id)?;
        signaling
            .send(Message::Offer {
                connection_id,
                sdp: offer_sdp,
            })
            .await?;

        transport.spawn_signaling_loop(signaling, candidate_rx, true);
        transport.wait_ready(config.connect_timeout).await?;
        Ok(transport)
    }

    /// Answers one previously received offer. This owns the signaling channel
    /// for the lifetime of this single inbound connection.
    #[tracing::instrument(skip(config, signaling, offer), fields(connection_id = offer.connection_id()))]
    pub async fn answer(
        config: &NetherNetConfig,
        signaling: Arc<dyn SignalingChannel>,
        offer: Message,
    ) -> Result<Self> {
        config.validate()?;
        let Message::Offer { connection_id, sdp } = offer else {
            return Err(NetherNetError::Signaling(
                "WebRTC answer requires a CONNECTREQUEST".to_owned(),
            ));
        };
        let (transport, candidate_rx) = Box::pin(Self::build(config, connection_id)).await?;
        let offer_sdp = sdp::normalize(&sdp)?;
        let remote_offer = RTCSessionDescription::offer(offer_sdp)
            .map_err(|error| transport_error("parse remote SDP offer", error))?;
        transport
            .peer_connection
            .set_remote_description(remote_offer)
            .await
            .map_err(|error| transport_error("set remote SDP offer", error))?;

        let answer = transport
            .peer_connection
            .create_answer(None)
            .await
            .map_err(|error| transport_error("create SDP answer", error))?;
        let answer_sdp = sdp::normalize(&answer.sdp)?;
        let local_answer = RTCSessionDescription::answer(answer_sdp.clone())
            .map_err(|error| transport_error("parse local SDP answer", error))?;
        transport
            .peer_connection
            .set_local_description(local_answer)
            .await
            .map_err(|error| transport_error("set local SDP answer", error))?;
        signaling
            .send(Message::Answer {
                connection_id,
                sdp: answer_sdp,
            })
            .await?;

        transport.spawn_signaling_loop(signaling, candidate_rx, false);
        transport.wait_ready(config.connect_timeout).await?;
        Ok(transport)
    }

    async fn build(
        config: &NetherNetConfig,
        connection_id: u64,
    ) -> Result<(Self, mpsc::Receiver<String>)> {
        let ice_servers = config
            .ice_servers
            .iter()
            .map(map_ice_server)
            .collect::<Vec<_>>();
        let configuration = RTCConfigurationBuilder::new()
            .with_ice_servers(ice_servers)
            .build();
        let (inbound_tx, inbound_rx) = mpsc::channel(DATA_CHANNEL_QUEUE);
        let (readiness_tx, _) = watch::channel(Readiness::default());
        let (event_tx, _) = broadcast::channel(EVENT_QUEUE);
        let state = Arc::new(SharedState {
            channels: RwLock::new(Channels::default()),
            inbound_tx,
            readiness_tx,
            event_tx,
        });
        let (candidate_tx, candidate_rx) = mpsc::channel(LOCAL_CANDIDATE_QUEUE);
        let handler = Arc::new(Handler {
            state: state.clone(),
            candidate_tx,
        });
        let send_buffer_limit = config.max_message_size.max(config.mtu + 1);
        let receive_buffer_size = u32::try_from(config.max_message_size).map_err(|_| {
            NetherNetError::InvalidConfig(
                "maximum message size exceeds WebRTC's SCTP receive window limit".to_owned(),
            )
        })?;
        let peer_connection: Arc<dyn PeerConnection> = Arc::new(
            Box::pin(
                PeerConnectionBuilder::new()
                    .with_configuration(configuration)
                    .with_handler(handler)
                    .with_udp_addrs(config.udp_bind_addresses.clone())
                    .with_sctp_receive_buffer_size(receive_buffer_size)
                    .with_data_channel_send_buffer_limit(send_buffer_limit)
                    .build(),
            )
            .await
            .map_err(|error| transport_error("build peer connection", error))?,
        );
        let cancellation = CancellationToken::new();
        Ok((
            Self {
                peer_connection,
                state,
                inbound_rx: Mutex::new(inbound_rx),
                cancellation,
                closed: AtomicBool::new(false),
                connection_id,
            },
            candidate_rx,
        ))
    }

    fn spawn_signaling_loop(
        &self,
        signaling: Arc<dyn SignalingChannel>,
        candidate_rx: mpsc::Receiver<String>,
        awaiting_answer: bool,
    ) {
        let peer_connection = self.peer_connection.clone();
        let state = self.state.clone();
        let cancellation = self.cancellation.clone();
        let connection_id = self.connection_id;
        tokio::spawn(async move {
            if let Err(error) = run_signaling_loop(
                peer_connection,
                signaling,
                candidate_rx,
                cancellation,
                connection_id,
                awaiting_answer,
                state.clone(),
            )
            .await
            {
                state.fail(error.to_string());
            }
        });
    }

    /// Waits until ICE/DTLS/SCTP and both data channels are ready.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let mut readiness = self.state.readiness_tx.subscribe();
        tokio::time::timeout(timeout, async {
            loop {
                let current = *readiness.borrow_and_update();
                if current.is_ready() {
                    return Ok(());
                }
                if current.is_terminal() {
                    return Err(NetherNetError::Transport(format!(
                        "WebRTC entered terminal state {:?}",
                        current.connection
                    )));
                }
                readiness
                    .changed()
                    .await
                    .map_err(|_| NetherNetError::TaskEnded)?;
            }
        })
        .await
        .map_err(|_| NetherNetError::Timeout(timeout))?
    }

    /// Sends one already-framed SCTP message on the requested channel.
    pub async fn send(&self, reliability: ChannelReliability, payload: Bytes) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetherNetError::SessionClosed);
        }
        let channel = {
            let channels = self.state.channels.read().await;
            match reliability {
                ChannelReliability::Reliable => channels.reliable.clone(),
                ChannelReliability::Unreliable => channels.unreliable.clone(),
            }
        }
        .ok_or_else(|| {
            NetherNetError::Transport(format!("{} is unavailable", reliability.label()))
        })?;
        channel
            .send(BytesMut::from(payload.as_ref()))
            .await
            .map_err(|error| transport_error("send data-channel message", error))
    }

    /// Receives the next SCTP message from either channel.
    pub async fn receive(&self) -> Result<Option<ChannelPacket>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        Ok(self.inbound_rx.lock().await.recv().await)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TransportEvent> {
        self.state.event_tx.subscribe()
    }

    pub fn connection_id(&self) -> u64 {
        self.connection_id
    }

    pub fn state(&self) -> TransportConnectionState {
        self.state.readiness_tx.borrow().connection
    }

    /// Returns the most recent nominated ICE-pair RTT measured by STUN.
    pub async fn round_trip_time(&self) -> Option<Duration> {
        let report = self
            .peer_connection
            .get_stats(Instant::now(), StatsSelector::None)
            .await;
        report
            .candidate_pairs()
            .filter(|pair| {
                pair.nominated
                    && pair.current_round_trip_time.is_finite()
                    && pair.current_round_trip_time >= 0.0
            })
            .filter_map(|pair| Duration::try_from_secs_f64(pair.current_round_trip_time).ok())
            .min()
    }

    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.cancellation.cancel();
        let (reliable, unreliable) = {
            let channels = self.state.channels.read().await;
            (channels.reliable.clone(), channels.unreliable.clone())
        };
        if let Some(channel) = reliable
            && let Err(error) = channel.close().await
        {
            tracing::debug!(%error, "reliable data channel close failed");
        }
        if let Some(channel) = unreliable
            && let Err(error) = channel.close().await
        {
            tracing::debug!(%error, "unreliable data channel close failed");
        }
        self.peer_connection
            .close()
            .await
            .map_err(|error| transport_error("close peer connection", error))?;
        self.state
            .set_connection_state(TransportConnectionState::Closed);
        Ok(())
    }
}

impl Drop for WebRtcTransport {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

async fn run_signaling_loop(
    peer_connection: Arc<dyn PeerConnection>,
    signaling: Arc<dyn SignalingChannel>,
    mut candidate_rx: mpsc::Receiver<String>,
    cancellation: CancellationToken,
    connection_id: u64,
    mut awaiting_answer: bool,
    state: Arc<SharedState>,
) -> Result<()> {
    let mut pending_candidates = Vec::new();
    loop {
        tokio::select! {
            () = cancellation.cancelled() => return Ok(()),
            candidate = candidate_rx.recv() => {
                let Some(candidate) = candidate else {
                    return Err(NetherNetError::TaskEnded);
                };
                signaling.send(Message::Candidate { connection_id, candidate }).await?;
            }
            message = signaling.receive() => {
                let Some(message) = message? else {
                    if state.readiness_tx.borrow().is_ready() {
                        return Ok(());
                    }
                    return Err(NetherNetError::Signaling(
                        "signaling channel closed before WebRTC was ready".to_owned()
                    ));
                };
                if message.connection_id() != connection_id {
                    tracing::debug!(
                        expected = connection_id,
                        actual = message.connection_id(),
                        "ignoring signal for another connection"
                    );
                    continue;
                }
                match message {
                    Message::Answer { sdp: answer_sdp, .. } if awaiting_answer => {
                        let answer_sdp = sdp::normalize(&answer_sdp)?;
                        let answer = RTCSessionDescription::answer(answer_sdp)
                            .map_err(|error| transport_error("parse remote SDP answer", error))?;
                        peer_connection
                            .set_remote_description(answer)
                            .await
                            .map_err(|error| transport_error("set remote SDP answer", error))?;
                        awaiting_answer = false;
                        for candidate in pending_candidates.drain(..) {
                            peer_connection
                                .add_ice_candidate(candidate)
                                .await
                                .map_err(|error| transport_error("add buffered ICE candidate", error))?;
                        }
                    }
                    Message::Candidate { candidate, .. } => {
                        let _ = state
                            .event_tx
                            .send(TransportEvent::RemoteIceCandidate(candidate.clone()));
                        let candidate = candidate_init(&candidate)?;
                        if awaiting_answer {
                            pending_candidates.push(candidate);
                        } else {
                            peer_connection
                                .add_ice_candidate(candidate)
                                .await
                                .map_err(|error| transport_error("add remote ICE candidate", error))?;
                        }
                    }
                    Message::Error { reason, .. } => {
                        return Err(NetherNetError::Signaling(format!(
                            "remote peer rejected the connection: {reason}"
                        )));
                    }
                    Message::Offer { .. } | Message::Answer { .. } => {
                        return Err(NetherNetError::Signaling(
                            "unexpected SDP message during active negotiation".to_owned()
                        ));
                    }
                }
            }
        }
    }
}

fn candidate_init(value: &str) -> Result<RTCIceCandidateInit> {
    if value.trim_start().starts_with('{') {
        return serde_json::from_str(value).map_err(NetherNetError::from);
    }
    Ok(RTCIceCandidateInit {
        candidate: value.to_owned(),
        sdp_mid: Some("0".to_owned()),
        sdp_mline_index: Some(0),
        username_fragment: None,
        url: None,
    })
}

fn map_ice_server(server: &IceServer) -> RTCIceServer {
    RTCIceServer {
        urls: server.urls.clone(),
        username: server.username.clone(),
        credential: server.credential.clone(),
    }
}

fn transport_error(context: &str, error: impl std::fmt::Display) -> NetherNetError {
    NetherNetError::Transport(format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemorySignaling {
        sender: mpsc::Sender<Message>,
        receiver: Mutex<mpsc::Receiver<Message>>,
    }

    #[async_trait]
    impl SignalingChannel for MemorySignaling {
        async fn send(&self, message: Message) -> Result<()> {
            self.sender
                .send(message)
                .await
                .map_err(|_| NetherNetError::TaskEnded)
        }

        async fn receive(&self) -> Result<Option<Message>> {
            Ok(self.receiver.lock().await.recv().await)
        }

        async fn close(&self) -> Result<()> {
            Ok(())
        }
    }

    fn memory_signaling_pair() -> (Arc<MemorySignaling>, Arc<MemorySignaling>) {
        let (left_tx, left_rx) = mpsc::channel(128);
        let (right_tx, right_rx) = mpsc::channel(128);
        (
            Arc::new(MemorySignaling {
                sender: left_tx,
                receiver: Mutex::new(right_rx),
            }),
            Arc::new(MemorySignaling {
                sender: right_tx,
                receiver: Mutex::new(left_rx),
            }),
        )
    }

    #[test]
    fn transport_is_send_sync_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<WebRtcTransport>();
    }

    #[test]
    fn maps_ice_credentials_without_loss() {
        let source = IceServer {
            urls: vec!["turn:relay.example:3478".to_owned()],
            username: "user".to_owned(),
            credential: "secret".to_owned(),
        };
        let mapped = map_ice_server(&source);
        assert_eq!(mapped.urls, source.urls);
        assert_eq!(mapped.username, source.username);
        assert_eq!(mapped.credential, source.credential);
    }

    #[test]
    fn accepts_raw_and_json_candidates() {
        let raw = candidate_init("candidate:x 1 udp 1 127.0.0.1 9 typ host").unwrap();
        assert_eq!(raw.sdp_mid.as_deref(), Some("0"));
        let encoded = serde_json::to_string(&raw).unwrap();
        assert_eq!(candidate_init(&encoded).unwrap(), raw);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn loopback_peers_negotiate_both_channels() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("rust_nethernet=trace")
            .with_test_writer()
            .try_init();
        let (dial_signaling, answer_signaling) = memory_signaling_pair();
        let config = NetherNetConfig {
            ice_servers: Vec::new(),
            udp_bind_addresses: vec!["127.0.0.1:0".to_owned()],
            connect_timeout: Duration::from_secs(15),
            ..NetherNetConfig::default()
        };

        let dial = WebRtcTransport::dial(&config, dial_signaling);
        let answer = async {
            let offer = answer_signaling
                .receive()
                .await?
                .ok_or(NetherNetError::TaskEnded)?;
            WebRtcTransport::answer(&config, answer_signaling, offer).await
        };
        let (dialed, answered) = tokio::join!(dial, answer);
        let dialed = dialed.unwrap();
        let answered = answered.unwrap();

        let expected = Bytes::from_static(&[0, 1, 2, 3]);
        dialed
            .send(ChannelReliability::Reliable, expected.clone())
            .await
            .unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), answered.receive())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(received.reliability, ChannelReliability::Reliable);
        assert_eq!(received.payload, expected);

        let (left_close, right_close) = tokio::join!(dialed.close(), answered.close());
        left_close.unwrap();
        right_close.unwrap();
    }
}
