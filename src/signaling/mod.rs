//! Signaling messages and channels used during WebRTC negotiation.

use std::{fmt, str::FromStr};

use async_trait::async_trait;

use crate::{NetherNetError, Result};

pub mod candidate;
pub mod json_rpc;
pub mod sdp;
pub mod websocket;

/// Canonical `NetherNet` signaling verb.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    Offer,
    Answer,
    Candidate,
    Error,
}

impl MessageKind {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Offer => "CONNECTREQUEST",
            Self::Answer => "CONNECTRESPONSE",
            Self::Candidate => "CANDIDATEADD",
            Self::Error => "CONNECTERROR",
        }
    }
}

impl fmt::Display for MessageKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_wire_str())
    }
}

impl FromStr for MessageKind {
    type Err = NetherNetError;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "CONNECTREQUEST" => Ok(Self::Offer),
            "CONNECTRESPONSE" => Ok(Self::Answer),
            "CANDIDATEADD" => Ok(Self::Candidate),
            "CONNECTERROR" => Ok(Self::Error),
            _ => Err(NetherNetError::Signaling(format!(
                "unknown signaling verb {value:?}"
            ))),
        }
    }
}

/// A typed `NetherNet` signaling message.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Message {
    Offer {
        connection_id: u64,
        sdp: String,
    },
    Answer {
        connection_id: u64,
        sdp: String,
    },
    Candidate {
        connection_id: u64,
        candidate: String,
    },
    Error {
        connection_id: u64,
        reason: String,
    },
}

impl Message {
    pub const fn kind(&self) -> MessageKind {
        match self {
            Self::Offer { .. } => MessageKind::Offer,
            Self::Answer { .. } => MessageKind::Answer,
            Self::Candidate { .. } => MessageKind::Candidate,
            Self::Error { .. } => MessageKind::Error,
        }
    }

    pub const fn connection_id(&self) -> u64 {
        match self {
            Self::Offer { connection_id, .. }
            | Self::Answer { connection_id, .. }
            | Self::Candidate { connection_id, .. }
            | Self::Error { connection_id, .. } => *connection_id,
        }
    }

    pub fn payload(&self) -> &str {
        match self {
            Self::Offer { sdp, .. } | Self::Answer { sdp, .. } => sdp,
            Self::Candidate { candidate, .. } => candidate,
            Self::Error { reason, .. } => reason,
        }
    }

    /// Encodes `VERB CONNECTION_ID PAYLOAD`, preserving spaces and SDP lines in
    /// the payload.
    pub fn to_wire(&self) -> String {
        format!(
            "{} {} {}",
            self.kind().as_wire_str(),
            self.connection_id(),
            self.payload()
        )
    }

    /// Parses one signaling message with bounded input allocation.
    pub fn from_wire(value: &str, maximum_length: usize) -> Result<Self> {
        if value.len() > maximum_length {
            return Err(NetherNetError::Signaling(format!(
                "signaling message length {} exceeds maximum {maximum_length}",
                value.len()
            )));
        }
        if value.contains('\0') {
            return Err(NetherNetError::Signaling(
                "signaling message contains a NUL byte".to_owned(),
            ));
        }
        let mut parts = value.splitn(3, ' ');
        let kind = parts
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing signaling verb".to_owned()))?
            .parse::<MessageKind>()?;
        let connection_id = parts
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing connection ID".to_owned()))?
            .parse::<u64>()
            .map_err(|error| {
                NetherNetError::Signaling(format!("invalid connection ID: {error}"))
            })?;
        let payload = parts
            .next()
            .filter(|payload| !payload.is_empty())
            .ok_or_else(|| NetherNetError::Signaling("missing signaling payload".to_owned()))?
            .to_owned();

        Ok(match kind {
            MessageKind::Offer => Self::Offer {
                connection_id,
                sdp: payload,
            },
            MessageKind::Answer => Self::Answer {
                connection_id,
                sdp: payload,
            },
            MessageKind::Candidate => Self::Candidate {
                connection_id,
                candidate: payload,
            },
            MessageKind::Error => Self::Error {
                connection_id,
                reason: payload,
            },
        })
    }
}

/// Object-safe asynchronous signaling transport.
#[async_trait]
pub trait SignalingChannel: Send + Sync + 'static {
    async fn send(&self, message: Message) -> Result<()>;
    async fn receive(&self) -> Result<Option<Message>>;
    async fn close(&self) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_round_trip_preserves_multiline_sdp() {
        let expected = Message::Offer {
            connection_id: u64::MAX,
            sdp: "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n".to_owned(),
        };
        assert_eq!(
            Message::from_wire(&expected.to_wire(), 4096).unwrap(),
            expected
        );
    }

    #[test]
    fn signal_requires_payload_and_valid_verb() {
        assert!(Message::from_wire("CONNECTREQUEST 42", 100).is_err());
        assert!(Message::from_wire("UNKNOWN 42 data", 100).is_err());
    }
}
