//! WebSocket framing (RFC 6455 section 5). Frames from a client are
//! masked and frames from a server are not: [`parse_header`] and
//! [`encode_frame`] are a server's, [`parse_server_header`] and
//! [`encode_masked_frame`] a client's.

/// What a frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opcode {
    /// More of a message begun by an earlier frame.
    Continuation,
    /// The start of a text message.
    Text,
    /// The start of a binary message.
    Binary,
    /// The end of the connection.
    Close,
    /// A request for a pong.
    Ping,
    /// The answer to a ping.
    Pong,
}

impl Opcode {
    const fn from_bits(bits: u8) -> Option<Opcode> {
        Some(match bits {
            0x0 => Opcode::Continuation,
            0x1 => Opcode::Text,
            0x2 => Opcode::Binary,
            0x8 => Opcode::Close,
            0x9 => Opcode::Ping,
            0xA => Opcode::Pong,
            _ => return None,
        })
    }

    const fn bits(self) -> u8 {
        match self {
            Opcode::Continuation => 0x0,
            Opcode::Text => 0x1,
            Opcode::Binary => 0x2,
            Opcode::Close => 0x8,
            Opcode::Ping => 0x9,
            Opcode::Pong => 0xA,
        }
    }

    /// Whether this is a control frame, which may arrive between the
    /// fragments of a message.
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Opcode::Close | Opcode::Ping | Opcode::Pong)
    }
}

/// Status codes carried by close frames (RFC 6455 section 7.4.1).
pub mod close {
    /// The purpose of the connection has been fulfilled.
    pub const NORMAL: u16 = 1000;
    /// The endpoint is going away: a server shutting down.
    pub const GOING_AWAY: u16 = 1001;
    /// The peer broke the protocol.
    pub const PROTOCOL_ERROR: u16 = 1002;
    /// A text message was not UTF-8.
    pub const INVALID_DATA: u16 = 1007;
    /// A message was larger than this endpoint accepts.
    pub const TOO_BIG: u16 = 1009;
    /// The server met a condition it did not expect.
    pub const INTERNAL_ERROR: u16 = 1011;

    /// Whether a peer may send `code` in a close frame.
    #[must_use]
    pub const fn is_sendable(code: u16) -> bool {
        matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
    }
}

/// A frame the peer may not send. Each one ends the connection with
/// [`close::PROTOCOL_ERROR`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A reserved bit is set; no extension was negotiated that uses it.
    ReservedBits,
    /// The opcode is not one RFC 6455 defines.
    UnknownOpcode,
    /// A frame from a client is not masked, or one from a server is.
    Unmasked,
    /// A control frame is fragmented or carries more than 125 bytes.
    BadControlFrame,
    /// A length is not in its shortest form, or has its top bit set.
    BadLength,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FrameError::ReservedBits => "reserved bits set",
            FrameError::UnknownOpcode => "unknown opcode",
            FrameError::Unmasked => "frame masked wrongly for its sender",
            FrameError::BadControlFrame => "bad control frame",
            FrameError::BadLength => "bad payload length",
        })
    }
}

impl std::error::Error for FrameError {}

/// The header of a frame from a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// Whether this frame ends its message.
    pub fin: bool,
    /// What the frame carries.
    pub opcode: Opcode,
    /// The key the payload is masked with.
    pub mask: [u8; 4],
    /// Payload bytes that follow the header.
    pub len: u64,
    /// Bytes the header itself occupies.
    pub header_len: usize,
}

/// Parse the frame header at the front of `buf`. `Ok(None)` means more
/// bytes are needed.
///
/// # Errors
/// If the client may not send such a frame.
pub fn parse_header(buf: &[u8]) -> Result<Option<FrameHeader>, FrameError> {
    parse(buf, true)
}

/// Parse the header of a frame from a server, which is not masked: its
/// [`FrameHeader::mask`] is all zeros, so [`unmask`] leaves the payload
/// as it is. `Ok(None)` means more bytes are needed.
///
/// # Errors
/// If a server may not send such a frame, a masked one included.
pub fn parse_server_header(buf: &[u8]) -> Result<Option<FrameHeader>, FrameError> {
    parse(buf, false)
}

fn parse(buf: &[u8], masked: bool) -> Result<Option<FrameHeader>, FrameError> {
    let (Some(&first), Some(&second)) = (buf.first(), buf.get(1)) else {
        return Ok(None);
    };
    if first & 0x70 != 0 {
        return Err(FrameError::ReservedBits);
    }
    let opcode = Opcode::from_bits(first & 0x0F).ok_or(FrameError::UnknownOpcode)?;
    let fin = first & 0x80 != 0;
    if masked != (second & 0x80 != 0) {
        return Err(FrameError::Unmasked);
    }
    let short = second & 0x7F;
    if opcode.is_control() && (!fin || short > 125) {
        return Err(FrameError::BadControlFrame);
    }
    let (len, at) = match short {
        126 => {
            let Some(bytes) = buf.get(2..4) else {
                return Ok(None);
            };
            let len = bytes.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
            if len < 126 {
                return Err(FrameError::BadLength);
            }
            (len, 4)
        }
        127 => {
            let Some(bytes) = buf.get(2..10) else {
                return Ok(None);
            };
            let len = bytes.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
            if len <= u64::from(u16::MAX) || len >> 63 != 0 {
                return Err(FrameError::BadLength);
            }
            (len, 10)
        }
        short => (u64::from(short), 2),
    };
    if !masked {
        return Ok(Some(FrameHeader {
            fin,
            opcode,
            mask: [0; 4],
            len,
            header_len: at,
        }));
    }
    let Some(&[a, b, c, d]) = buf.get(at..at + 4) else {
        return Ok(None);
    };
    Ok(Some(FrameHeader {
        fin,
        opcode,
        mask: [a, b, c, d],
        len,
        header_len: at + 4,
    }))
}

/// Remove (or apply) a mask over `payload`, in place.
pub fn unmask(payload: &mut [u8], mask: [u8; 4]) {
    // Eight bytes at a time, then whatever is left.
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = payload.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        chunk.copy_from_slice(&(u64::from_ne_bytes(word) ^ wide).to_ne_bytes());
    }
    for (byte, key) in chunks.into_remainder().iter_mut().zip(mask.iter().cycle()) {
        *byte ^= key;
    }
}

/// Append an unmasked frame, as a server sends them.
pub fn encode_frame(out: &mut Vec<u8>, opcode: Opcode, fin: bool, payload: &[u8]) {
    out.push(opcode.bits() | if fin { 0x80 } else { 0 });
    push_length(out, payload.len(), 0);
    out.extend_from_slice(payload);
}

/// Append a frame masked with `mask`, as a client sends them. The mask
/// should be new and unpredictable for each frame.
pub fn encode_masked_frame(
    out: &mut Vec<u8>,
    opcode: Opcode,
    fin: bool,
    payload: &[u8],
    mask: [u8; 4],
) {
    out.push(opcode.bits() | if fin { 0x80 } else { 0 });
    push_length(out, payload.len(), 0x80);
    out.extend_from_slice(&mask);
    let at = out.len();
    out.extend_from_slice(payload);
    if let Some(body) = out.get_mut(at..) {
        unmask(body, mask);
    }
}

/// Append a payload length in its shortest form, with `mask_bit` set on
/// its first byte.
fn push_length(out: &mut Vec<u8>, len: usize, mask_bit: u8) {
    if len < 126 {
        out.push(len as u8 | mask_bit);
    } else if let Ok(len) = u16::try_from(len) {
        out.push(126 | mask_bit);
        out.extend_from_slice(&len.to_be_bytes());
    } else {
        out.push(127 | mask_bit);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
}

/// Append a close frame. `reason` is cut to fit the 125 bytes a control
/// frame may carry, at a character boundary.
pub fn encode_close(out: &mut Vec<u8>, code: u16, reason: &str) {
    let mut end = reason.len().min(123);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let reason = reason.get(..end).unwrap_or("");
    out.push(Opcode::Close.bits() | 0x80);
    out.push((2 + reason.len()) as u8);
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(reason.as_bytes());
}

/// Append the payload of a close frame: `code`, then `reason` cut to
/// fit the 125 bytes a control frame may carry, at a character boundary.
pub fn close_payload(out: &mut Vec<u8>, code: u16, reason: &str) {
    let mut end = reason.len().min(123);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(reason.get(..end).unwrap_or("").as_bytes());
}

/// What a close frame's payload says: the status code, if one was given,
/// and the reason.
///
/// # Errors
/// If the payload is one byte long, the code is one a peer may not send,
/// or the reason is not UTF-8.
pub fn parse_close(payload: &[u8]) -> Result<(Option<u16>, &str), FrameError> {
    match payload {
        [] => Ok((None, "")),
        [high, low, reason @ ..] => {
            let code = u16::from_be_bytes([*high, *low]);
            let reason = std::str::from_utf8(reason).map_err(|_| FrameError::BadControlFrame)?;
            if close::is_sendable(code) {
                Ok((Some(code), reason))
            } else {
                Err(FrameError::BadControlFrame)
            }
        }
        [_] => Err(FrameError::BadControlFrame),
    }
}

/// The base64 alphabet (RFC 4648 section 4).
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Append `data` in base64, padded.
pub fn base64_encode(out: &mut Vec<u8>, data: &[u8]) {
    for group in data.chunks(3) {
        let bytes = [
            group.first().copied().unwrap_or(0),
            group.get(1).copied().unwrap_or(0),
            group.get(2).copied().unwrap_or(0),
        ];
        let word = u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]);
        for (at, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if at <= group.len() {
                let index = (word >> shift) as usize & 0x3F;
                out.push(BASE64.get(index).copied().unwrap_or(b'='));
            } else {
                out.push(b'=');
            }
        }
    }
}

/// Whether `key` is what a `Sec-WebSocket-Key` header must be: sixteen
/// bytes in base64.
#[must_use]
pub fn is_valid_key(key: &str) -> bool {
    let key = key.as_bytes();
    key.len() == 24
        && key.ends_with(b"==")
        && key
            .get(..22)
            .is_some_and(|body| body.iter().all(|b| BASE64.contains(b)))
}

/// Appended to the client's key before hashing (RFC 6455 section 1.3).
pub const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// The `Sec-WebSocket-Accept` value for a client's key: the base64 of
/// the SHA-1 of the key and [`ACCEPT_GUID`]. It proves the server read
/// the handshake, and has nothing to do with secrecy.
#[must_use]
pub fn accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + ACCEPT_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(ACCEPT_GUID.as_bytes());
    let hash = crate::sha1::digest(&input);
    let mut out = Vec::with_capacity(28);
    base64_encode(&mut out, &hash);
    String::from_utf8(out).unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A masked frame as a client would send it.
    fn client_frame(first: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = vec![first];
        match payload.len() {
            n @ 0..=125 => out.push(0x80 | n as u8),
            n @ 126..=65535 => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(&mask);
        let mut masked = payload.to_vec();
        unmask(&mut masked, mask);
        out.extend_from_slice(&masked);
        out
    }

    #[test]
    fn a_client_masks_what_it_sends() {
        // Section 5.7's "Hello", masked as a client sends it.
        let mut out = Vec::new();
        encode_masked_frame(
            &mut out,
            Opcode::Text,
            true,
            b"Hello",
            [0x37, 0xfa, 0x21, 0x3d],
        );
        assert_eq!(
            out,
            [0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]
        );
        for len in [0, 125, 126, 65535, 65536] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut out = Vec::new();
            encode_masked_frame(&mut out, Opcode::Binary, false, &payload, [1, 2, 3, 4]);
            assert_eq!(out, client_frame(0x02, &payload, [1, 2, 3, 4]));
            let header = parse_header(&out).unwrap().unwrap();
            let mut body = out[header.header_len..].to_vec();
            unmask(&mut body, header.mask);
            assert_eq!(body, payload);
        }
    }

    #[test]
    fn a_client_reads_what_a_server_sends() {
        for len in [0, 5, 126, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut out = Vec::new();
            encode_frame(&mut out, Opcode::Binary, true, &payload);
            let header = parse_server_header(&out).unwrap().unwrap();
            assert_eq!((header.fin, header.opcode), (true, Opcode::Binary));
            assert_eq!(header.len, len as u64);
            assert_eq!(&out[header.header_len..], &payload[..]);
            assert_eq!(parse_server_header(&out[..header.header_len - 1]), Ok(None));
        }
        // A server may not mask; a client must.
        let masked = client_frame(0x82, b"x", [1, 2, 3, 4]);
        assert_eq!(parse_server_header(&masked), Err(FrameError::Unmasked));
        let mut unmasked = Vec::new();
        encode_frame(&mut unmasked, Opcode::Binary, true, b"x");
        assert_eq!(parse_header(&unmasked), Err(FrameError::Unmasked));
        let mut payload = Vec::new();
        close_payload(&mut payload, close::NORMAL, "bye");
        assert_eq!(parse_close(&payload), Ok((Some(close::NORMAL), "bye")));
    }

    #[test]
    fn the_rfc_examples() {
        // Section 5.7: a single-frame masked text message, "Hello".
        let wire = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        let header = parse_header(&wire).unwrap().unwrap();
        assert_eq!(
            (header.fin, header.opcode, header.len, header.header_len),
            (true, Opcode::Text, 5, 6)
        );
        let mut payload = wire[6..].to_vec();
        unmask(&mut payload, header.mask);
        assert_eq!(payload, b"Hello");

        // The same message unmasked, as a server sends it.
        let mut out = Vec::new();
        encode_frame(&mut out, Opcode::Text, true, b"Hello");
        assert_eq!(out, [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]);

        // 256 and 65536 bytes of binary: the two longer length forms.
        out.clear();
        encode_frame(&mut out, Opcode::Binary, true, &[0; 256]);
        assert_eq!(out[..4], [0x82, 0x7E, 0x01, 0x00]);
        out.clear();
        encode_frame(&mut out, Opcode::Binary, true, &vec![0; 65536]);
        assert_eq!(out[..10], [0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0]);
    }

    #[test]
    fn every_length_form_round_trips_and_every_prefix_waits() {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536, 70_000] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let wire = client_frame(0x82, &payload, [1, 2, 3, 4]);
            let header = parse_header(&wire).unwrap().unwrap();
            assert_eq!(header.len, len as u64);
            for cut in 0..header.header_len {
                assert_eq!(parse_header(&wire[..cut]), Ok(None), "len {len} cut {cut}");
            }
            let mut body = wire[header.header_len..].to_vec();
            unmask(&mut body, header.mask);
            assert_eq!(body, payload);
        }
    }

    #[test]
    fn frames_a_client_may_not_send() {
        let err = |wire: &[u8]| parse_header(wire).unwrap_err();
        assert_eq!(err(&[0xC1, 0x80, 0, 0, 0, 0]), FrameError::ReservedBits);
        assert_eq!(err(&[0x83, 0x80, 0, 0, 0, 0]), FrameError::UnknownOpcode);
        assert_eq!(err(&[0x8B, 0x80, 0, 0, 0, 0]), FrameError::UnknownOpcode);
        assert_eq!(err(&[0x81, 0x05, b'H']), FrameError::Unmasked);
        // A fragmented ping, and one with 126 bytes.
        assert_eq!(err(&[0x09, 0x80, 0, 0, 0, 0]), FrameError::BadControlFrame);
        assert_eq!(err(&[0x89, 0xFE, 0, 126]), FrameError::BadControlFrame);
        // Lengths that are not in their shortest form.
        assert_eq!(err(&[0x82, 0xFE, 0, 125]), FrameError::BadLength);
        assert_eq!(
            err(&[0x82, 0xFF, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF]),
            FrameError::BadLength
        );
        assert_eq!(
            err(&[0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0]),
            FrameError::BadLength
        );
    }

    #[test]
    fn close_payloads() {
        assert_eq!(parse_close(&[]), Ok((None, "")));
        assert_eq!(parse_close(&[0x03, 0xE8]), Ok((Some(1000), "")));
        assert_eq!(parse_close(b"\x03\xE9bye"), Ok((Some(1001), "bye")));
        assert_eq!(parse_close(b"\x0F\xA0app"), Ok((Some(4000), "app")));
        for bad in [
            &[0x03][..],
            &[0x03, 0xED],
            &[0x03, 0xEE],
            &[0, 0],
            &[0x03, 0xE8, 0xFF],
        ] {
            assert_eq!(
                parse_close(bad),
                Err(FrameError::BadControlFrame),
                "{bad:?}"
            );
        }
        let mut out = Vec::new();
        encode_close(&mut out, 1000, "done");
        assert_eq!(out, b"\x88\x06\x03\xE8done");
        out.clear();
        encode_close(&mut out, 1001, &"é".repeat(100));
        assert_eq!(out.len(), 2 + 2 + 122);
        assert!(std::str::from_utf8(&out[4..]).is_ok());
    }

    #[test]
    fn base64_and_keys() {
        let encode = |data: &[u8]| {
            let mut out = Vec::new();
            base64_encode(&mut out, data);
            String::from_utf8(out).unwrap()
        };
        // RFC 4648 section 10.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain.as_bytes()), encoded);
        }
        assert_eq!(encode(&[0xFB, 0xFF, 0xBE]), "+/++");
        assert!(is_valid_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(!is_valid_key("dGhlIHNhbXBsZSBub25jZQ="));
        assert!(!is_valid_key("dGhlIHNhbXBsZSBub25j!Q=="));
        assert!(!is_valid_key(""));
    }
}
