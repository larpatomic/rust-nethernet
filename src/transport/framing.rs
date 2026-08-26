//! `NetherNet` SCTP message fragmentation and bounded reassembly.

use std::collections::HashMap;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{NetherNetError, Result};

/// Bedrock's maximum payload in one `NetherNet` SCTP message.
pub const BEDROCK_SEGMENT_PAYLOAD: usize = 10_000;
/// A one-byte remaining-segment counter permits at most 256 segments.
pub const MAX_BEDROCK_SEGMENTS: usize = 256;

/// Optional extended-frame flag indicating reliable delivery.
pub const FLAG_RELIABLE: u16 = 0x0001;
/// Optional extended-frame flag indicating a fragmented message.
pub const FLAG_FRAGMENT: u16 = 0x0002;
/// Optional extended-frame flag indicating the last fragment.
pub const FLAG_FINAL_FRAGMENT: u16 = 0x0004;

/// Splits packets using the countdown framing understood by Bedrock `NetherNet`.
#[derive(Clone, Debug)]
pub struct BedrockFragmenter {
    segment_payload: usize,
    max_message_size: usize,
}

impl Default for BedrockFragmenter {
    fn default() -> Self {
        Self {
            segment_payload: BEDROCK_SEGMENT_PAYLOAD,
            max_message_size: BEDROCK_SEGMENT_PAYLOAD * MAX_BEDROCK_SEGMENTS,
        }
    }
}

impl BedrockFragmenter {
    /// Creates a fragmenter with checked limits.
    pub fn new(segment_payload: usize, max_message_size: usize) -> Result<Self> {
        if segment_payload == 0 {
            return Err(NetherNetError::InvalidConfig(
                "segment payload must be non-zero".to_owned(),
            ));
        }
        if max_message_size == 0
            || max_message_size > segment_payload.saturating_mul(MAX_BEDROCK_SEGMENTS)
        {
            return Err(NetherNetError::InvalidConfig(format!(
                "message limit must be between 1 and {} bytes for this segment size",
                segment_payload.saturating_mul(MAX_BEDROCK_SEGMENTS)
            )));
        }
        Ok(Self {
            segment_payload,
            max_message_size,
        })
    }

    /// Maximum packet bytes carried by one SCTP message, excluding the
    /// countdown byte.
    pub const fn segment_payload(&self) -> usize {
        self.segment_payload
    }

    /// Returns one or more complete SCTP messages, each prefixed by the number
    /// of fragments still promised after it.
    pub fn fragment(&self, packet: &Bytes) -> Result<Vec<Bytes>> {
        if packet.len() > self.max_message_size {
            return Err(NetherNetError::Protocol(format!(
                "packet length {} exceeds maximum {}",
                packet.len(),
                self.max_message_size
            )));
        }

        if packet.is_empty() {
            return Ok(vec![Bytes::from_static(&[0])]);
        }

        let segment_count = packet.len().div_ceil(self.segment_payload);
        if segment_count > MAX_BEDROCK_SEGMENTS {
            return Err(NetherNetError::Protocol(format!(
                "packet requires {segment_count} segments; NetherNet permits {MAX_BEDROCK_SEGMENTS}"
            )));
        }

        let mut fragments = Vec::with_capacity(segment_count);
        for index in 0..segment_count {
            let start = index * self.segment_payload;
            let end = packet.len().min(start + self.segment_payload);
            let remaining = u8::try_from(segment_count - index - 1).map_err(|_| {
                NetherNetError::Protocol("segment countdown does not fit in one byte".to_owned())
            })?;
            let mut frame = BytesMut::with_capacity(1 + end - start);
            frame.put_u8(remaining);
            frame.extend_from_slice(&packet[start..end]);
            fragments.push(frame.freeze());
        }
        Ok(fragments)
    }
}

/// Stateful decoder for Bedrock's remaining-segments framing.
#[derive(Debug)]
pub struct BedrockReassembler {
    promised_segments: Option<u8>,
    buffer: BytesMut,
    max_message_size: usize,
}

impl BedrockReassembler {
    pub fn new(max_message_size: usize) -> Result<Self> {
        if max_message_size == 0 {
            return Err(NetherNetError::InvalidConfig(
                "reassembly limit must be non-zero".to_owned(),
            ));
        }
        Ok(Self {
            promised_segments: None,
            buffer: BytesMut::new(),
            max_message_size,
        })
    }

    /// Consumes an SCTP message and yields a packet when its countdown reaches
    /// zero. Single-segment payloads are returned as a zero-copy slice.
    pub fn push(&mut self, mut frame: Bytes) -> Result<Option<Bytes>> {
        if frame.is_empty() {
            return Err(NetherNetError::Protocol(
                "NetherNet segment is missing its countdown byte".to_owned(),
            ));
        }
        let remaining = frame.get_u8();

        match self.promised_segments {
            None if remaining == 0 => {
                if frame.len() > self.max_message_size {
                    return Err(self.oversized_error(frame.len()));
                }
                return Ok(Some(frame));
            }
            None => {
                self.promised_segments = Some(remaining);
                self.buffer.clear();
            }
            Some(previous) if previous.saturating_sub(1) == remaining => {
                self.promised_segments = Some(remaining);
            }
            Some(previous) => {
                self.reset();
                return Err(NetherNetError::Protocol(format!(
                    "invalid segment countdown: expected {}, received {remaining}",
                    previous.saturating_sub(1)
                )));
            }
        }

        let new_length = self.buffer.len().checked_add(frame.len()).ok_or_else(|| {
            self.reset();
            NetherNetError::Protocol("reassembled packet length overflowed".to_owned())
        })?;
        if new_length > self.max_message_size {
            self.reset();
            return Err(self.oversized_error(new_length));
        }
        self.buffer.extend_from_slice(&frame);

        if remaining == 0 {
            self.promised_segments = None;
            return Ok(Some(self.buffer.split().freeze()));
        }
        Ok(None)
    }

    pub fn reset(&mut self) {
        self.promised_segments = None;
        self.buffer.clear();
    }

    fn oversized_error(&self, actual: usize) -> NetherNetError {
        NetherNetError::Protocol(format!(
            "reassembled packet length {actual} exceeds maximum {}",
            self.max_message_size
        ))
    }
}

/// Six-byte optional extension header composed entirely of 16-bit fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtendedHeader {
    pub flags: u16,
    pub message_id: u16,
    pub fragment_index: u16,
}

impl ExtendedHeader {
    pub const ENCODED_LEN: usize = 6;

    pub fn encode(self, output: &mut BytesMut) {
        output.put_u16_le(self.flags);
        output.put_u16_le(self.message_id);
        output.put_u16_le(self.fragment_index);
    }

    pub fn decode(input: &mut Bytes) -> Result<Self> {
        if input.len() < Self::ENCODED_LEN {
            return Err(NetherNetError::Protocol(
                "extended fragment header is truncated".to_owned(),
            ));
        }
        Ok(Self {
            flags: input.get_u16_le(),
            message_id: input.get_u16_le(),
            fragment_index: input.get_u16_le(),
        })
    }
}

#[derive(Debug)]
struct ExtendedMessage {
    reliable: bool,
    next_index: u16,
    payload: BytesMut,
}

/// Bounded reassembler for the optional flagged extension framing.
#[derive(Debug)]
pub struct ExtendedReassembler {
    messages: HashMap<u16, ExtendedMessage>,
    max_in_flight: usize,
    max_message_size: usize,
}

impl ExtendedReassembler {
    pub fn new(max_in_flight: usize, max_message_size: usize) -> Result<Self> {
        if max_in_flight == 0 || max_message_size == 0 {
            return Err(NetherNetError::InvalidConfig(
                "extended reassembly limits must be non-zero".to_owned(),
            ));
        }
        Ok(Self {
            messages: HashMap::new(),
            max_in_flight,
            max_message_size,
        })
    }

    /// Reassembles an extension frame. This is not the Bedrock wire format and
    /// must only be enabled when both peers explicitly negotiate it.
    pub fn push(&mut self, mut frame: Bytes) -> Result<Option<(bool, Bytes)>> {
        let header = ExtendedHeader::decode(&mut frame)?;
        let known_flags = FLAG_RELIABLE | FLAG_FRAGMENT | FLAG_FINAL_FRAGMENT;
        if header.flags & !known_flags != 0 {
            return Err(NetherNetError::Protocol(format!(
                "unknown extended frame flags: {:#06x}",
                header.flags & !known_flags
            )));
        }

        let reliable = header.flags & FLAG_RELIABLE != 0;
        let fragmented = header.flags & FLAG_FRAGMENT != 0;
        let final_fragment = header.flags & FLAG_FINAL_FRAGMENT != 0;

        if !fragmented {
            if header.fragment_index != 0 || final_fragment {
                return Err(NetherNetError::Protocol(
                    "unfragmented extension frame has fragment-only fields".to_owned(),
                ));
            }
            if frame.len() > self.max_message_size {
                return Err(NetherNetError::Protocol(
                    "extension frame exceeds maximum message size".to_owned(),
                ));
            }
            return Ok(Some((reliable, frame)));
        }

        if header.fragment_index == 0 {
            if self.messages.len() >= self.max_in_flight
                && !self.messages.contains_key(&header.message_id)
            {
                return Err(NetherNetError::Protocol(
                    "too many extension messages are awaiting fragments".to_owned(),
                ));
            }
            self.messages.insert(
                header.message_id,
                ExtendedMessage {
                    reliable,
                    next_index: 0,
                    payload: BytesMut::new(),
                },
            );
        }

        let message = self.messages.get_mut(&header.message_id).ok_or_else(|| {
            NetherNetError::Protocol(format!(
                "fragment {} arrived without fragment zero",
                header.fragment_index
            ))
        })?;
        if message.next_index != header.fragment_index || message.reliable != reliable {
            self.messages.remove(&header.message_id);
            return Err(NetherNetError::Protocol(
                "extension fragment sequence or reliability changed".to_owned(),
            ));
        }
        let new_length = message
            .payload
            .len()
            .checked_add(frame.len())
            .ok_or_else(|| {
                NetherNetError::Protocol("extension message length overflowed".to_owned())
            })?;
        if new_length > self.max_message_size {
            self.messages.remove(&header.message_id);
            return Err(NetherNetError::Protocol(
                "extension message exceeds maximum size".to_owned(),
            ));
        }
        message.payload.extend_from_slice(&frame);

        if final_fragment {
            let message = self.messages.remove(&header.message_id).ok_or_else(|| {
                NetherNetError::Protocol("extension message disappeared".to_owned())
            })?;
            return Ok(Some((message.reliable, message.payload.freeze())));
        }
        let Some(next_index) = message.next_index.checked_add(1) else {
            self.messages.remove(&header.message_id);
            return Err(NetherNetError::Protocol(
                "extension fragment index overflowed".to_owned(),
            ));
        };
        message.next_index = next_index;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bedrock_single_segment_round_trip() {
        let packet = Bytes::from_static(b"hello bedrock");
        let fragments = BedrockFragmenter::default().fragment(&packet).unwrap();
        assert_eq!(fragments.len(), 1);
        assert_eq!(fragments[0][0], 0);

        let mut decoder = BedrockReassembler::new(1024).unwrap();
        assert_eq!(decoder.push(fragments[0].clone()).unwrap(), Some(packet));
    }

    #[test]
    fn bedrock_large_packet_uses_decreasing_countdown() {
        let packet = Bytes::from(vec![0x5a; BEDROCK_SEGMENT_PAYLOAD * 2 + 17]);
        let fragments = BedrockFragmenter::default().fragment(&packet).unwrap();
        assert_eq!(fragments.len(), 3);
        assert_eq!(
            [fragments[0][0], fragments[1][0], fragments[2][0]],
            [2, 1, 0]
        );

        let mut decoder = BedrockReassembler::new(packet.len()).unwrap();
        assert!(decoder.push(fragments[0].clone()).unwrap().is_none());
        assert!(decoder.push(fragments[1].clone()).unwrap().is_none());
        assert_eq!(decoder.push(fragments[2].clone()).unwrap(), Some(packet));
    }

    #[test]
    fn bedrock_reassembler_resets_after_bad_countdown() {
        let mut decoder = BedrockReassembler::new(1024).unwrap();
        assert!(decoder.push(Bytes::from_static(&[2, 1])).unwrap().is_none());
        assert!(decoder.push(Bytes::from_static(&[0, 2])).is_err());
        assert_eq!(
            decoder.push(Bytes::from_static(&[0, 3])).unwrap(),
            Some(Bytes::from_static(&[3]))
        );
    }

    #[test]
    fn extended_header_round_trips() {
        let expected = ExtendedHeader {
            flags: FLAG_RELIABLE | FLAG_FRAGMENT,
            message_id: 42,
            fragment_index: 7,
        };
        let mut encoded = BytesMut::new();
        expected.encode(&mut encoded);
        assert_eq!(
            ExtendedHeader::decode(&mut encoded.freeze()).unwrap(),
            expected
        );
    }

    fn extension_frame(header: ExtendedHeader, payload: &[u8]) -> Bytes {
        let mut frame = BytesMut::new();
        header.encode(&mut frame);
        frame.extend_from_slice(payload);
        frame.freeze()
    }

    #[test]
    fn extended_interleaved_messages_reassemble() {
        let mut decoder = ExtendedReassembler::new(2, 128).unwrap();
        let first = extension_frame(
            ExtendedHeader {
                flags: FLAG_RELIABLE | FLAG_FRAGMENT,
                message_id: 1,
                fragment_index: 0,
            },
            b"hello ",
        );
        let other = extension_frame(
            ExtendedHeader {
                flags: 0,
                message_id: 2,
                fragment_index: 0,
            },
            b"movement",
        );
        let final_frame = extension_frame(
            ExtendedHeader {
                flags: FLAG_RELIABLE | FLAG_FRAGMENT | FLAG_FINAL_FRAGMENT,
                message_id: 1,
                fragment_index: 1,
            },
            b"world",
        );

        assert!(decoder.push(first).unwrap().is_none());
        assert_eq!(
            decoder.push(other).unwrap(),
            Some((false, Bytes::from_static(b"movement")))
        );
        assert_eq!(
            decoder.push(final_frame).unwrap(),
            Some((true, Bytes::from_static(b"hello world")))
        );
    }
}
