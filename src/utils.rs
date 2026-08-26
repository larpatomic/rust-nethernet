//! Checked binary helpers shared by the wire protocols.

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::{NetherNetError, Result};

const MAX_VAR_U32_BYTES: usize = 5;

/// Encodes an unsigned 32-bit integer using Bedrock's base-128 varint format.
pub fn put_var_u32(output: &mut BytesMut, mut value: u32) {
    while value >= 0x80 {
        output.put_u8((value.to_le_bytes()[0] & 0x7f) | 0x80);
        value >>= 7;
    }
    output.put_u8(value.to_le_bytes()[0]);
}

/// Decodes a Bedrock unsigned varint without advancing the input.
pub fn decode_var_u32(input: &[u8]) -> Result<(u32, usize)> {
    let mut value = 0_u32;

    for (index, byte) in input.iter().copied().take(MAX_VAR_U32_BYTES).enumerate() {
        let payload = u32::from(byte & 0x7f);
        if index == 4 && payload > 0x0f {
            return Err(NetherNetError::Protocol(
                "unsigned 32-bit varint overflow".to_owned(),
            ));
        }
        value |= payload << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }

    if input.len() < MAX_VAR_U32_BYTES {
        Err(NetherNetError::Protocol(
            "truncated unsigned 32-bit varint".to_owned(),
        ))
    } else {
        Err(NetherNetError::Protocol(
            "unsigned 32-bit varint exceeds five bytes".to_owned(),
        ))
    }
}

/// Writes a byte string prefixed by a checked unsigned varint length.
pub fn put_var_bytes(output: &mut BytesMut, value: &[u8]) -> Result<()> {
    let length = u32::try_from(value.len()).map_err(|_| {
        NetherNetError::Protocol("byte string is too large for a varuint32 length".to_owned())
    })?;
    put_var_u32(output, length);
    output.extend_from_slice(value);
    Ok(())
}

/// Takes a varint-length-prefixed byte string without copying its payload.
pub fn take_var_bytes(input: &mut Bytes, maximum: usize) -> Result<Bytes> {
    let (length, prefix_length) = decode_var_u32(input.as_ref())?;
    let length = usize::try_from(length)
        .map_err(|_| NetherNetError::Protocol("byte string length is unsupported".to_owned()))?;
    if length > maximum {
        return Err(NetherNetError::Protocol(format!(
            "byte string length {length} exceeds configured maximum {maximum}"
        )));
    }
    let total = prefix_length.checked_add(length).ok_or_else(|| {
        NetherNetError::Protocol("byte string length calculation overflowed".to_owned())
    })?;
    if input.len() < total {
        return Err(NetherNetError::Protocol(format!(
            "truncated byte string: need {length} payload bytes, have {}",
            input.len().saturating_sub(prefix_length)
        )));
    }

    input.advance(prefix_length);
    Ok(input.split_to(length))
}

/// Writes a UTF-8 string with a varint byte-length prefix.
pub fn put_string(output: &mut BytesMut, value: &str) -> Result<()> {
    put_var_bytes(output, value.as_bytes())
}

/// Reads a UTF-8 string with a bounded varint byte-length prefix.
pub fn take_string(input: &mut Bytes, maximum: usize) -> Result<String> {
    let bytes = take_var_bytes(input, maximum)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|error| NetherNetError::Protocol(format!("string is not UTF-8: {error}")))
}

/// Reads a little-endian 16-bit integer from the front of a byte buffer.
pub fn take_u16_le(input: &mut Bytes) -> Result<u16> {
    if input.remaining() < size_of::<u16>() {
        return Err(NetherNetError::Protocol(
            "truncated little-endian u16".to_owned(),
        ));
    }
    Ok(input.get_u16_le())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_u32_round_trips_boundary_values() {
        for expected in [0, 1, 127, 128, 16_383, 16_384, u32::MAX] {
            let mut encoded = BytesMut::new();
            put_var_u32(&mut encoded, expected);
            let (actual, consumed) = decode_var_u32(&encoded).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(consumed, encoded.len());
        }
    }

    #[test]
    fn malformed_var_u32_is_rejected() {
        assert!(decode_var_u32(&[0x80]).is_err());
        assert!(decode_var_u32(&[0xff, 0xff, 0xff, 0xff, 0x10]).is_err());
        assert!(decode_var_u32(&[0x80, 0x80, 0x80, 0x80, 0x80]).is_err());
    }

    #[test]
    fn length_prefixed_bytes_are_zero_copy() {
        let mut encoded = BytesMut::new();
        put_var_bytes(&mut encoded, b"nethernet").unwrap();
        let mut encoded = encoded.freeze();
        let decoded = take_var_bytes(&mut encoded, 32).unwrap();
        assert_eq!(decoded, &b"nethernet"[..]);
        assert!(encoded.is_empty());
    }

    #[test]
    fn bounded_bytes_reject_oversized_values() {
        let mut encoded = BytesMut::new();
        put_var_bytes(&mut encoded, b"too large").unwrap();
        assert!(take_var_bytes(&mut encoded.freeze(), 3).is_err());
    }
}
