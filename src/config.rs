use std::{path::PathBuf, time::Duration};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{NetherNetError, Result};

/// Stable Minecraft Bedrock client identity advertised to Realms and signaling.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BedrockCompatibility {
    /// Human-facing Bedrock release number.
    pub client_version: String,
    /// Bedrock packet protocol number, when packet-level negotiation needs it.
    pub protocol_version: u32,
    /// Realms API semantic version header.
    pub realms_version: String,
}

impl BedrockCompatibility {
    /// Compatibility settings for Minecraft Bedrock 26.44.
    pub fn v26_44() -> Self {
        // 26.44 is a 26.40-family patch and retains network protocol 2168.
        Self::new("1.26.44", 2_168, "1.26.44")
    }

    /// Creates compatibility settings with explicit version identifiers.
    pub fn new(
        client_version: impl Into<String>,
        protocol_version: u32,
        realms_version: impl Into<String>,
    ) -> Self {
        Self {
            client_version: client_version.into(),
            protocol_version,
            realms_version: realms_version.into(),
        }
    }
}

impl Default for BedrockCompatibility {
    fn default() -> Self {
        Self::v26_44()
    }
}

/// ICE server configuration used to establish a peer connection.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub credential: String,
}

impl std::fmt::Debug for IceServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IceServer")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field(
                "credential",
                &if self.credential.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .finish()
    }
}

impl IceServer {
    pub fn stun(url: impl Into<String>) -> Self {
        Self {
            urls: vec![url.into()],
            username: String::new(),
            credential: String::new(),
        }
    }
}

/// Runtime configuration shared by clients, listeners, and sessions.
#[derive(Clone, Debug)]
pub struct NetherNetConfig {
    pub ice_servers: Vec<IceServer>,
    pub connect_timeout: Duration,
    pub signaling_timeout: Duration,
    pub idle_timeout: Duration,
    pub ping_interval: Duration,
    pub mtu: usize,
    pub max_message_size: usize,
    pub udp_bind_addresses: Vec<String>,
    pub signaling_endpoint: Option<Url>,
    pub realms_endpoint: Url,
    pub auth_cache_path: PathBuf,
    pub compatibility: BedrockCompatibility,
}

impl Default for NetherNetConfig {
    fn default() -> Self {
        Self {
            ice_servers: vec![IceServer::stun("stun:stun.l.google.com:19302")],
            connect_timeout: Duration::from_secs(30),
            signaling_timeout: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(60),
            ping_interval: Duration::from_secs(5),
            mtu: 10_000,
            max_message_size: 2_560_000,
            udp_bind_addresses: vec!["0.0.0.0:0".to_owned()],
            signaling_endpoint: None,
            realms_endpoint: Url::parse("https://pocket.realms.minecraft.net/")
                .expect("the built-in Realms URL is valid"),
            auth_cache_path: PathBuf::from(".auth_cache.json"),
            compatibility: BedrockCompatibility::default(),
        }
    }
}

impl NetherNetConfig {
    /// Validates limits before any network resources are allocated.
    pub fn validate(&self) -> Result<()> {
        const HEADER_LEN: usize = 1;

        if self.mtu <= HEADER_LEN {
            return Err(NetherNetError::InvalidConfig(format!(
                "MTU must exceed the {HEADER_LEN}-byte framing header"
            )));
        }
        if self.max_message_size < self.mtu {
            return Err(NetherNetError::InvalidConfig(
                "maximum message size must be at least the MTU".to_owned(),
            ));
        }
        if self.connect_timeout.is_zero()
            || self.signaling_timeout.is_zero()
            || self.idle_timeout.is_zero()
            || self.ping_interval.is_zero()
        {
            return Err(NetherNetError::InvalidConfig(
                "timeouts and ping interval must be non-zero".to_owned(),
            ));
        }
        if self.compatibility.client_version.trim().is_empty()
            || self.compatibility.realms_version.trim().is_empty()
            || self.compatibility.protocol_version == 0
        {
            return Err(NetherNetError::InvalidConfig(
                "Bedrock compatibility versions cannot be empty".to_owned(),
            ));
        }
        if self.ice_servers.iter().any(|server| server.urls.is_empty()) {
            return Err(NetherNetError::InvalidConfig(
                "each ICE server must contain at least one URL".to_owned(),
            ));
        }
        if self.udp_bind_addresses.is_empty()
            || self
                .udp_bind_addresses
                .iter()
                .any(|address| address.trim().is_empty())
        {
            return Err(NetherNetError::InvalidConfig(
                "at least one non-empty UDP bind address is required".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        NetherNetConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_mtu_smaller_than_header() {
        let config = NetherNetConfig {
            mtu: 1,
            ..NetherNetConfig::default()
        };
        assert!(matches!(
            config.validate(),
            Err(NetherNetError::InvalidConfig(_))
        ));
    }
}
