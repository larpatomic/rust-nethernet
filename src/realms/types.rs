//! Bedrock Realms response schemas.

use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{NetherNetError, Result};

/// A player entry included in Realm metadata when membership is expanded.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealmPlayer {
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub operator: bool,
    #[serde(default)]
    pub accepted: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub permission: String,
}

/// One of a Realm's three world slots.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealmSlot {
    #[serde(default)]
    pub options: String,
    #[serde(default)]
    pub slot_id: u8,
}

/// Metadata returned by the Bedrock worlds and invite-link endpoints.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub struct RealmWorld {
    pub id: u64,
    #[serde(default)]
    pub remote_subscription_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default, rename = "ownerUUID")]
    pub owner_uuid: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub motd: String,
    #[serde(default)]
    pub default_permission: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub days_left: i64,
    #[serde(default)]
    pub expired: bool,
    #[serde(default)]
    pub expired_trial: bool,
    #[serde(default)]
    pub grace_period: bool,
    #[serde(default)]
    pub world_type: String,
    #[serde(default)]
    pub players: Option<Vec<RealmPlayer>>,
    #[serde(default)]
    pub max_players: u32,
    #[serde(default)]
    pub minigame_name: Option<String>,
    #[serde(default)]
    pub minigame_id: Option<u64>,
    #[serde(default)]
    pub minigame_image: Option<String>,
    #[serde(default)]
    pub active_slot: u8,
    #[serde(default)]
    pub slots: Option<Vec<RealmSlot>>,
    #[serde(default)]
    pub member: bool,
    #[serde(default)]
    pub club_id: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Parsed host and port from a successful Realms join.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RealmAddress {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for RealmAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(formatter, "[{}]:{}", self.host, self.port)
        } else {
            write!(formatter, "{}:{}", self.host, self.port)
        }
    }
}

impl FromStr for RealmAddress {
    type Err = NetherNetError;

    fn from_str(value: &str) -> Result<Self> {
        let value = value.trim();
        let (host, port, is_ipv6) = if let Some(rest) = value.strip_prefix('[') {
            let (host, port) = rest.rsplit_once("]:").ok_or_else(|| {
                NetherNetError::Realms("bracketed Realm address has no port".to_owned())
            })?;
            (host, port, true)
        } else {
            let (host, port) = value
                .rsplit_once(':')
                .ok_or_else(|| NetherNetError::Realms("Realm address has no port".to_owned()))?;
            if host.contains(':') {
                return Err(NetherNetError::Realms(
                    "IPv6 Realm addresses must use brackets".to_owned(),
                ));
            }
            (host, port, false)
        };
        if host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(NetherNetError::Realms(
                "Realm address has an invalid host".to_owned(),
            ));
        }
        if is_ipv6 {
            host.parse::<std::net::Ipv6Addr>().map_err(|error| {
                NetherNetError::Realms(format!("Realm address has an invalid IPv6 host: {error}"))
            })?;
        } else {
            url::Host::parse(host).map_err(|error| {
                NetherNetError::Realms(format!("Realm address has an invalid host: {error}"))
            })?;
        }
        let port = port.parse::<u16>().map_err(|error| {
            NetherNetError::Realms(format!("Realm address has an invalid port: {error}"))
        })?;
        if port == 0 {
            return Err(NetherNetError::Realms(
                "Realm address port cannot be zero".to_owned(),
            ));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }
}

/// Optional extension used by private relays that attach `NetherNet` signaling
/// data to a normal Realms join response.
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetherNetJoinParameters {
    #[serde(alias = "signalingUrl")]
    pub signaling_endpoint: Url,
    #[serde(alias = "serverNetworkId", alias = "netherNetId")]
    pub network_id: String,
    #[serde(alias = "token", alias = "signalingToken")]
    pub authorization: String,
}

impl fmt::Debug for NetherNetJoinParameters {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NetherNetJoinParameters")
            .field("signaling_endpoint", &self.signaling_endpoint)
            .field("network_id", &self.network_id)
            .field("authorization", &"<redacted>")
            .finish()
    }
}

/// Response from `/worlds/{realmId}/join`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinResponse {
    pub address: String,
    #[serde(default)]
    pub pending_update: bool,
    #[serde(default)]
    pub resource_pack_url: Option<Url>,
    #[serde(default)]
    pub resource_pack_hash: Option<String>,
    #[serde(default, rename = "netherNet", alias = "nethernet")]
    pub nethernet: Option<NetherNetJoinParameters>,
}

impl JoinResponse {
    pub fn server_address(&self) -> Result<RealmAddress> {
        self.address.parse()
    }
}

/// Result of resolving (and, when necessary, accepting) an invite and joining.
#[derive(Clone, Debug)]
pub struct RealmConnection {
    pub invite_code: String,
    pub world: RealmWorld,
    pub join: JoinResponse,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_parser_supports_dns_ipv4_and_bracketed_ipv6() {
        assert_eq!(
            "realm.example:19132".parse::<RealmAddress>().unwrap(),
            RealmAddress {
                host: "realm.example".to_owned(),
                port: 19_132
            }
        );
        assert_eq!(
            "[2001:db8::1]:19133".parse::<RealmAddress>().unwrap(),
            RealmAddress {
                host: "2001:db8::1".to_owned(),
                port: 19_133
            }
        );
        assert!("2001:db8::1:19133".parse::<RealmAddress>().is_err());
    }

    #[test]
    fn nethernet_debug_redacts_authorization() {
        let parameters = NetherNetJoinParameters {
            signaling_endpoint: Url::parse("wss://signal.example/ws").unwrap(),
            network_id: "42".to_owned(),
            authorization: "secret".to_owned(),
        };
        assert!(!format!("{parameters:?}").contains("secret"));
    }
}
