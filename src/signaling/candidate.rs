//! Parsing and serialization for ICE candidate attribute values.

use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use crate::{NetherNetError, Result};

/// ICE candidate transport protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateTransport {
    Udp,
    Tcp,
}

impl fmt::Display for CandidateTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        })
    }
}

impl FromStr for CandidateTransport {
    type Err = NetherNetError;

    fn from_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("udp") {
            Ok(Self::Udp)
        } else if value.eq_ignore_ascii_case("tcp") {
            Ok(Self::Tcp)
        } else {
            Err(NetherNetError::Signaling(format!(
                "unsupported ICE transport {value:?}"
            )))
        }
    }
}

/// Standard ICE candidate type.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CandidateType {
    Host,
    Srflx,
    Prflx,
    Relay,
}

impl fmt::Display for CandidateType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Host => "host",
            Self::Srflx => "srflx",
            Self::Prflx => "prflx",
            Self::Relay => "relay",
        })
    }
}

impl FromStr for CandidateType {
    type Err = NetherNetError;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "host" => Ok(Self::Host),
            "srflx" => Ok(Self::Srflx),
            "prflx" => Ok(Self::Prflx),
            "relay" => Ok(Self::Relay),
            _ => Err(NetherNetError::Signaling(format!(
                "unsupported ICE candidate type {value:?}"
            ))),
        }
    }
}

/// Parsed ICE candidate, including extensions used by Bedrock clients.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IceCandidate {
    pub foundation: String,
    pub component: u16,
    pub transport: CandidateTransport,
    pub priority: u32,
    pub address: String,
    pub port: u16,
    pub candidate_type: CandidateType,
    pub extensions: BTreeMap<String, String>,
}

impl IceCandidate {
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > 8 * 1024 || value.contains(['\r', '\n', '\0']) {
            return Err(NetherNetError::Signaling(
                "ICE candidate is oversized or contains control characters".to_owned(),
            ));
        }
        let value = value.strip_prefix("a=").unwrap_or(value);
        let mut fields = value.split_whitespace();
        let foundation = fields
            .next()
            .and_then(|field| field.strip_prefix("candidate:"))
            .filter(|field| !field.is_empty())
            .ok_or_else(|| {
                NetherNetError::Signaling("ICE candidate is missing its foundation".to_owned())
            })?
            .to_owned();
        let component = parse_field(fields.next(), "component")?;
        let transport = fields
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing ICE transport".to_owned()))?
            .parse()?;
        let priority = parse_field(fields.next(), "priority")?;
        let address = fields
            .next()
            .filter(|field| !field.is_empty())
            .ok_or_else(|| NetherNetError::Signaling("missing ICE address".to_owned()))?
            .to_owned();
        let port = parse_field(fields.next(), "port")?;
        if fields.next() != Some("typ") {
            return Err(NetherNetError::Signaling(
                "ICE candidate is missing the typ marker".to_owned(),
            ));
        }
        let candidate_type = fields
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing ICE candidate type".to_owned()))?
            .parse()?;

        let remaining = fields.collect::<Vec<_>>();
        if remaining.len() % 2 != 0 {
            return Err(NetherNetError::Signaling(
                "ICE candidate extension is missing a value".to_owned(),
            ));
        }
        let mut extensions = BTreeMap::new();
        for pair in remaining.chunks_exact(2) {
            if extensions
                .insert(pair[0].to_owned(), pair[1].to_owned())
                .is_some()
            {
                return Err(NetherNetError::Signaling(format!(
                    "duplicate ICE candidate extension {:?}",
                    pair[0]
                )));
            }
        }

        Ok(Self {
            foundation,
            component,
            transport,
            priority,
            address,
            port,
            candidate_type,
            extensions,
        })
    }

    pub fn to_sdp(&self) -> String {
        let mut value = format!(
            "candidate:{} {} {} {} {} {} typ {}",
            self.foundation,
            self.component,
            self.transport,
            self.priority,
            self.address,
            self.port,
            self.candidate_type
        );
        for (key, extension_value) in &self.extensions {
            value.push(' ');
            value.push_str(key);
            value.push(' ');
            value.push_str(extension_value);
        }
        value
    }
}

fn parse_field<T>(value: Option<&str>, name: &str) -> Result<T>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    value
        .ok_or_else(|| NetherNetError::Signaling(format!("missing ICE {name}")))?
        .parse::<T>()
        .map_err(|error| NetherNetError::Signaling(format!("invalid ICE {name}: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bedrock_candidate_parses_and_serializes() {
        let wire = "candidate:842163049 1 udp 1677734911 192.0.2.1 61705 typ srflx generation 0 network-cost 10 network-id 1 raddr 0.0.0.0 rport 61705 ufrag Ab+C";
        let candidate = IceCandidate::parse(wire).unwrap();
        assert_eq!(candidate.transport, CandidateTransport::Udp);
        assert_eq!(candidate.candidate_type, CandidateType::Srflx);
        assert_eq!(IceCandidate::parse(&candidate.to_sdp()).unwrap(), candidate);
    }

    #[test]
    fn malformed_candidates_are_rejected() {
        assert!(IceCandidate::parse("candidate:x 1 udp 5 127.0.0.1").is_err());
        assert!(
            IceCandidate::parse("candidate:x 1 udp 5 127.0.0.1 10 typ host generation").is_err()
        );
    }
}
