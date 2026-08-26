//! High-level packet session over a negotiated `NetherNet` transport.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::{
    NetherNetConfig, NetherNetError, Result,
    transport::{
        ChannelReliability, TransportConnectionState, TransportEvent, WebRtcTransport,
        framing::{BedrockFragmenter, BedrockReassembler},
    },
};

/// User-facing lifecycle state for a `NetherNet` session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SessionState {
    Connecting,
    Open,
    Disconnected,
    Failed,
    Closed,
}

/// Point-in-time packet and network telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionSnapshot {
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub frames_sent: u64,
    pub frames_received: u64,
    pub round_trip_time: Option<Duration>,
    pub uptime: Duration,
}

#[derive(Default)]
struct Counters {
    packets_sent: AtomicU64,
    packets_received: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    frames_sent: AtomicU64,
    frames_received: AtomicU64,
}

/// Async send/receive API with Bedrock-compatible chunking and reassembly.
pub struct NetherNetSession {
    transport: Arc<WebRtcTransport>,
    fragmenter: BedrockFragmenter,
    reliable_reassembler: Mutex<BedrockReassembler>,
    unreliable_reassembler: Mutex<BedrockReassembler>,
    counters: Counters,
    started_at: Instant,
    closed: AtomicBool,
}

impl NetherNetSession {
    pub(crate) fn new(transport: WebRtcTransport, config: &NetherNetConfig) -> Result<Self> {
        Ok(Self {
            transport: Arc::new(transport),
            fragmenter: BedrockFragmenter::new(config.mtu, config.max_message_size)?,
            reliable_reassembler: Mutex::new(BedrockReassembler::new(config.max_message_size)?),
            unreliable_reassembler: Mutex::new(BedrockReassembler::new(config.max_message_size)?),
            counters: Counters::default(),
            started_at: Instant::now(),
            closed: AtomicBool::new(false),
        })
    }

    /// Sends a packet on the ordered, reliable channel.
    #[tracing::instrument(skip(self, packet), fields(bytes = packet.len()))]
    pub async fn send(&self, packet: Bytes) -> Result<()> {
        self.send_with_reliability(packet, ChannelReliability::Reliable)
            .await
    }

    /// Sends a packet on the unordered, non-retransmitted channel.
    ///
    /// Packets larger than the configured single-frame payload are rejected
    /// because one dropped fragment would make countdown reassembly ambiguous.
    #[tracing::instrument(skip(self, packet), fields(bytes = packet.len()))]
    pub async fn send_unreliable(&self, packet: Bytes) -> Result<()> {
        let limit = self.fragmenter.segment_payload();
        if packet.len() > limit {
            return Err(NetherNetError::Protocol(format!(
                "unreliable packet length {} exceeds the single-segment limit {limit}",
                packet.len()
            )));
        }
        self.send_with_reliability(packet, ChannelReliability::Unreliable)
            .await
    }

    async fn send_with_reliability(
        &self,
        packet: Bytes,
        reliability: ChannelReliability,
    ) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NetherNetError::SessionClosed);
        }
        let packet_length = packet.len();
        let fragments = self.fragmenter.fragment(&packet)?;
        let frame_count = u64::try_from(fragments.len()).unwrap_or(u64::MAX);
        for fragment in fragments {
            self.transport.send(reliability, fragment).await?;
        }
        saturating_add(&self.counters.packets_sent, 1);
        saturating_add(
            &self.counters.bytes_sent,
            u64::try_from(packet_length).unwrap_or(u64::MAX),
        );
        saturating_add(&self.counters.frames_sent, frame_count);
        Ok(())
    }

    /// Receives and reassembles the next complete packet from either channel.
    #[tracing::instrument(skip(self))]
    pub async fn receive(&self) -> Result<Option<Bytes>> {
        if self.closed.load(Ordering::Acquire) {
            return Ok(None);
        }
        loop {
            let Some(frame) = self.transport.receive().await? else {
                return Ok(None);
            };
            saturating_add(&self.counters.frames_received, 1);
            if frame.reliability == ChannelReliability::Unreliable
                && frame
                    .payload
                    .first()
                    .is_some_and(|remaining| *remaining != 0)
            {
                self.unreliable_reassembler.lock().await.reset();
                return Err(NetherNetError::Protocol(
                    "fragmented packet arrived on UnreliableDataChannel".to_owned(),
                ));
            }
            let packet = match frame.reliability {
                ChannelReliability::Reliable => {
                    self.reliable_reassembler.lock().await.push(frame.payload)?
                }
                ChannelReliability::Unreliable => self
                    .unreliable_reassembler
                    .lock()
                    .await
                    .push(frame.payload)?,
            };
            if let Some(packet) = packet {
                saturating_add(&self.counters.packets_received, 1);
                saturating_add(
                    &self.counters.bytes_received,
                    u64::try_from(packet.len()).unwrap_or(u64::MAX),
                );
                return Ok(Some(packet));
            }
        }
    }

    /// Returns the RTT maintained by WebRTC's ICE consent checks. No custom
    /// bytes are injected into the Bedrock packet stream.
    pub async fn ping(&self) -> Option<Duration> {
        self.transport.round_trip_time().await
    }

    pub fn state(&self) -> SessionState {
        if self.closed.load(Ordering::Acquire) {
            return SessionState::Closed;
        }
        match self.transport.state() {
            TransportConnectionState::New | TransportConnectionState::Connecting => {
                SessionState::Connecting
            }
            TransportConnectionState::Connected => SessionState::Open,
            TransportConnectionState::Disconnected => SessionState::Disconnected,
            TransportConnectionState::Failed => SessionState::Failed,
            TransportConnectionState::Closed => SessionState::Closed,
        }
    }

    pub async fn snapshot(&self) -> SessionSnapshot {
        SessionSnapshot {
            packets_sent: self.counters.packets_sent.load(Ordering::Relaxed),
            packets_received: self.counters.packets_received.load(Ordering::Relaxed),
            bytes_sent: self.counters.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.counters.bytes_received.load(Ordering::Relaxed),
            frames_sent: self.counters.frames_sent.load(Ordering::Relaxed),
            frames_received: self.counters.frames_received.load(Ordering::Relaxed),
            round_trip_time: self.ping().await,
            uptime: self.started_at.elapsed(),
        }
    }

    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<TransportEvent> {
        self.transport.subscribe()
    }

    pub fn connection_id(&self) -> u64 {
        self.transport.connection_id()
    }

    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.transport.close().await
    }
}

fn saturating_add(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_is_send_sync_static() {
        fn assert_bounds<T: Send + Sync + 'static>() {}
        assert_bounds::<NetherNetSession>();
    }
}
