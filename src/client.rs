//! Outbound `NetherNet` client.

use std::sync::Arc;

use url::Url;

use crate::{
    NetherNetConfig, Result,
    session::NetherNetSession,
    signaling::{SignalingChannel, json_rpc::JsonRpcSignaling, websocket::WebSocketSignaling},
    transport::WebRtcTransport,
};

/// Configured factory for outbound sessions.
#[derive(Clone, Debug, Default)]
pub struct NetherNetClient {
    config: NetherNetConfig,
}

impl NetherNetClient {
    pub fn new(config: NetherNetConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &NetherNetConfig {
        &self.config
    }

    /// Dials through an already connected signaling implementation.
    pub async fn connect(&self, signaling: Arc<dyn SignalingChannel>) -> Result<NetherNetSession> {
        let transport = WebRtcTransport::dial(&self.config, signaling).await?;
        NetherNetSession::new(transport, &self.config)
    }

    /// Connects to Minecraft's legacy Xbox signaling relay. `authorization`
    /// must be the exact `MCToken` authorization value expected by the relay.
    pub async fn connect_websocket(
        &self,
        local_network_id: &str,
        remote_network_id: &str,
        authorization: &str,
    ) -> Result<NetherNetSession> {
        let base = match &self.config.signaling_endpoint {
            Some(endpoint) => endpoint.clone(),
            None => Url::parse("wss://signal.franchise.minecraft-services.net/")?,
        };
        let endpoint = WebSocketSignaling::endpoint(&base, local_network_id)?;
        self.connect_relay(endpoint, remote_network_id, authorization)
            .await
    }

    /// Connects to an explicit regional signaling endpoint and adopts its
    /// short-lived TURN credentials.
    pub async fn connect_relay(
        &self,
        endpoint: Url,
        remote_network_id: &str,
        authorization: &str,
    ) -> Result<NetherNetSession> {
        let signaling = WebSocketSignaling::connect(
            endpoint,
            authorization,
            remote_network_id,
            self.config.signaling_timeout,
        )
        .await?;
        let credentials = signaling
            .receive_credentials(self.config.signaling_timeout)
            .await?;
        let mut config = self.config.clone();
        config.ice_servers = credentials.ice_servers();
        let transport = WebRtcTransport::dial(&config, Arc::new(signaling)).await?;
        NetherNetSession::new(transport, &config)
    }

    /// Connects through Minecraft services' JSON-RPC signaling endpoint.
    ///
    /// `authorization` is a Bedrock services `MCToken`; it is never retained.
    pub async fn connect_json_rpc(
        &self,
        endpoint: Url,
        local_network_id: &str,
        remote_network_id: &str,
        authorization: &str,
    ) -> Result<NetherNetSession> {
        let signaling = JsonRpcSignaling::connect(
            endpoint,
            authorization,
            local_network_id,
            remote_network_id,
            self.config.signaling_timeout,
        )
        .await?;
        let credentials = signaling
            .receive_credentials(self.config.signaling_timeout)
            .await?;
        let mut config = self.config.clone();
        config.ice_servers = credentials.ice_servers().to_vec();
        let transport = WebRtcTransport::dial(&config, Arc::new(signaling)).await?;
        NetherNetSession::new(transport, &config)
    }
}
