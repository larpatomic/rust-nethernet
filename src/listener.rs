//! Inbound offer acceptance for `NetherNet` hosts.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    NetherNetConfig, NetherNetError, Result,
    session::NetherNetSession,
    signaling::{Message, SignalingChannel},
    transport::WebRtcTransport,
};

/// Accepts one inbound peer from a dedicated signaling channel.
///
/// Xbox relay channels are scoped to a local network ID. Create another
/// listener/channel for each concurrently advertised host identity.
pub struct NetherNetListener {
    config: NetherNetConfig,
    signaling: Arc<dyn SignalingChannel>,
    accepted: AtomicBool,
}

impl NetherNetListener {
    pub fn new(config: NetherNetConfig, signaling: Arc<dyn SignalingChannel>) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            signaling,
            accepted: AtomicBool::new(false),
        })
    }

    /// Waits for `CONNECTREQUEST` and completes answer/ICE negotiation.
    #[tracing::instrument(skip(self))]
    pub async fn accept(&self) -> Result<NetherNetSession> {
        if self.accepted.swap(true, Ordering::AcqRel) {
            return Err(NetherNetError::Signaling(
                "this dedicated listener has already accepted a peer".to_owned(),
            ));
        }
        let offer = loop {
            match self.signaling.receive().await? {
                Some(message @ Message::Offer { .. }) => break message,
                Some(message) => {
                    tracing::debug!(kind = %message.kind(), "ignoring signal before inbound offer");
                }
                None => return Err(NetherNetError::SessionClosed),
            }
        };
        let transport =
            WebRtcTransport::answer(&self.config, self.signaling.clone(), offer).await?;
        NetherNetSession::new(transport, &self.config)
    }

    pub async fn close(&self) -> Result<()> {
        self.signaling.close().await
    }
}
