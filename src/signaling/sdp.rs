//! Bedrock SDP normalization and DTLS fingerprint validation.

use std::fmt;

use crate::{NetherNetError, Result};

const MAX_SDP_LENGTH: usize = 256 * 1024;

/// A validated DTLS certificate fingerprint from an SDP attribute.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DtlsFingerprint {
    pub algorithm: String,
    pub value: String,
}

impl fmt::Display for DtlsFingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.algorithm, self.value)
    }
}

/// Normalizes SDP to CRLF line endings and validates its data-channel section.
pub fn normalize(sdp: &str) -> Result<String> {
    if sdp.len() > MAX_SDP_LENGTH || sdp.contains('\0') {
        return Err(NetherNetError::Signaling(
            "SDP is oversized or contains a NUL byte".to_owned(),
        ));
    }
    let unix_lines = sdp.replace("\r\n", "\n").replace('\r', "\n");
    let lines = unix_lines
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();

    if lines.first().copied() != Some("v=0") {
        return Err(NetherNetError::Signaling(
            "SDP must begin with v=0".to_owned(),
        ));
    }
    if !lines
        .iter()
        .any(|line| line.starts_with("m=application ") && line.contains("webrtc-datachannel"))
    {
        return Err(NetherNetError::Signaling(
            "SDP does not describe a WebRTC data channel".to_owned(),
        ));
    }
    if !lines.iter().any(|line| line.starts_with("a=fingerprint:")) {
        return Err(NetherNetError::Signaling(
            "SDP is missing a DTLS fingerprint".to_owned(),
        ));
    }

    Ok(format!("{}\r\n", lines.join("\r\n")))
}

/// Applies the origin shape expected by Bedrock's `NetherNet` implementation.
pub fn normalize_bedrock_offer(sdp: &str, session_id: u64) -> Result<String> {
    let normalized = normalize(sdp)?;
    let replacement = format!("o=- {session_id} 2 IN IP4 127.0.0.1");
    let mut replaced = false;
    let lines = normalized
        .split("\r\n")
        .filter(|line| !line.is_empty())
        .map(|line| {
            if line.starts_with("o=") {
                replaced = true;
                replacement.as_str()
            } else {
                line
            }
        })
        .collect::<Vec<_>>();
    if !replaced {
        return Err(NetherNetError::Signaling(
            "SDP is missing its origin line".to_owned(),
        ));
    }
    Ok(format!("{}\r\n", lines.join("\r\n")))
}

/// Extracts and validates every DTLS fingerprint in an SDP document.
pub fn fingerprints(sdp: &str) -> Result<Vec<DtlsFingerprint>> {
    let mut parsed = Vec::new();
    for line in sdp.replace("\r\n", "\n").lines() {
        let Some(value) = line.trim().strip_prefix("a=fingerprint:") else {
            continue;
        };
        let mut parts = value.split_whitespace();
        let algorithm = parts
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing fingerprint algorithm".to_owned()))?
            .to_ascii_lowercase();
        let fingerprint = parts
            .next()
            .ok_or_else(|| NetherNetError::Signaling("missing fingerprint value".to_owned()))?;
        if parts.next().is_some() {
            return Err(NetherNetError::Signaling(
                "DTLS fingerprint contains extra fields".to_owned(),
            ));
        }

        let expected_octets = match algorithm.as_str() {
            "sha-256" => 32,
            "sha-384" => 48,
            "sha-512" => 64,
            _ => {
                return Err(NetherNetError::Signaling(format!(
                    "unsupported DTLS fingerprint algorithm {algorithm:?}"
                )));
            }
        };
        let octets = fingerprint.split(':').collect::<Vec<_>>();
        if octets.len() != expected_octets
            || octets.iter().any(|octet| {
                octet.len() != 2 || !octet.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        {
            return Err(NetherNetError::Signaling(format!(
                "invalid {algorithm} DTLS fingerprint"
            )));
        }
        parsed.push(DtlsFingerprint {
            algorithm,
            value: fingerprint.to_ascii_uppercase(),
        });
    }

    if parsed.is_empty() {
        return Err(NetherNetError::Signaling(
            "SDP contains no DTLS fingerprints".to_owned(),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sdp() -> String {
        let fingerprint = (0..32).map(|_| "AB").collect::<Vec<_>>().join(":");
        format!(
            "v=0\no=rtc 99 0 IN IP4 0.0.0.0\ns=-\nt=0 0\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\na=fingerprint:sha-256 {fingerprint}\na=sctp-port:5000\n"
        )
    }

    #[test]
    fn offer_normalization_rewrites_origin_and_line_endings() {
        let normalized = normalize_bedrock_offer(&sample_sdp(), 42).unwrap();
        assert!(normalized.contains("\r\no=- 42 2 IN IP4 127.0.0.1\r\n"));
        assert!(normalized.ends_with("\r\n"));
    }

    #[test]
    fn parses_sha256_fingerprint() {
        let parsed = fingerprints(&sample_sdp()).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].algorithm, "sha-256");
    }
}
