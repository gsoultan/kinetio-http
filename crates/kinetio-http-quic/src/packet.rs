//! Packet headers, packet numbers and packet protection (RFC 9000,
//! section 17; RFC 9001, section 5).

use std::ops::Range;

use rustls::quic::PacketKey;

use crate::keys::Keys;
use crate::varint;

/// QUIC version 1.
pub const VERSION_1: u32 = 1;
/// The longest connection ID version 1 allows.
pub const MAX_CID_LEN: usize = 20;
/// Bytes of packet number this implementation writes. Always the full
/// four, which costs a few bytes and removes a class of mistakes.
const PN_LEN: usize = 4;
/// Bytes of ciphertext sampled for header protection.
const SAMPLE_LEN: usize = 16;
const TAG_LEN: usize = 16;

/// The kinds of packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Carries the first handshake messages, under keys anyone can derive.
    Initial,
    /// Early data; never accepted here.
    ZeroRtt,
    /// Carries the rest of the handshake.
    Handshake,
    /// A server's demand that the client prove its address.
    Retry,
    /// Everything after the handshake: the short header.
    Short,
}

/// Why a packet was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    /// Too short, or its header makes no sense. Drop it.
    Malformed,
    /// A long header with a version other than 1. Answer with a Version
    /// Negotiation packet (see [`long_header_ids`]).
    UnsupportedVersion,
    /// It failed authentication: corrupted, forged or for other keys.
    /// Drop it.
    Authentication,
    /// It is authentic but sets reserved header bits, which is a
    /// connection error (`PROTOCOL_VIOLATION`).
    ReservedBits,
}

impl std::fmt::Display for PacketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PacketError::Malformed => "malformed packet",
            PacketError::UnsupportedVersion => "unsupported QUIC version",
            PacketError::Authentication => "packet failed authentication",
            PacketError::ReservedBits => "reserved header bits set",
        })
    }
}

impl std::error::Error for PacketError {}

/// The part of a packet's header that is readable without keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    /// What kind of packet this is.
    pub kind: Kind,
    /// The destination connection ID.
    pub dcid: &'a [u8],
    /// The source connection ID; empty in a short header.
    pub scid: &'a [u8],
    /// The address validation token of an Initial packet.
    pub token: &'a [u8],
    /// Where the protected packet number starts.
    pn_offset: usize,
    /// The length of the whole packet. A datagram may hold more packets
    /// after it.
    pub len: usize,
}

/// The version and connection IDs of any long-header packet, whatever its
/// version: what a Version Negotiation packet has to echo.
#[must_use]
pub fn long_header_ids(packet: &[u8]) -> Option<(u32, &[u8], &[u8])> {
    let (&[first, v0, v1, v2, v3, dcid_len], rest) = packet.split_first_chunk::<6>()?;
    if first & 0x80 == 0 {
        return None;
    }
    let (dcid, rest) = rest.split_at_checked(usize::from(dcid_len))?;
    let (&scid_len, rest) = rest.split_first()?;
    let scid = rest.get(..usize::from(scid_len))?;
    Some((u32::from_be_bytes([v0, v1, v2, v3]), dcid, scid))
}

/// Read the header of the packet at the front of `datagram`.
/// `local_cid_len` is the length of the connection IDs this endpoint
/// issues, which a short header does not spell out.
///
/// # Errors
/// If the packet is malformed or of another version.
pub fn parse(datagram: &[u8], local_cid_len: usize) -> Result<Header<'_>, PacketError> {
    let first = *datagram.first().ok_or(PacketError::Malformed)?;
    let malformed = PacketError::Malformed;
    let header = if first & 0x80 == 0 {
        let dcid = datagram.get(1..1 + local_cid_len).ok_or(malformed)?;
        Header {
            kind: Kind::Short,
            dcid,
            scid: &[],
            token: &[],
            pn_offset: 1 + local_cid_len,
            len: datagram.len(),
        }
    } else {
        let (version, dcid, scid) = long_header_ids(datagram).ok_or(malformed)?;
        if version != VERSION_1 {
            return Err(PacketError::UnsupportedVersion);
        }
        if dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN {
            return Err(malformed);
        }
        let kind = match (first >> 4) & 3 {
            0 => Kind::Initial,
            1 => Kind::ZeroRtt,
            2 => Kind::Handshake,
            _ => Kind::Retry,
        };
        let mut at = 7 + dcid.len() + scid.len();
        let mut rest = datagram.get(at..).ok_or(malformed)?;
        let mut token: &[u8] = &[];
        if kind == Kind::Retry {
            // No packet number or length: the rest is token and tag.
            return Ok(Header {
                kind,
                dcid,
                scid,
                token: rest,
                pn_offset: datagram.len(),
                len: datagram.len(),
            });
        }
        if kind == Kind::Initial {
            let (token_len, after) = varint::read(rest).ok_or(malformed)?;
            let token_len = usize::try_from(token_len).map_err(|_| malformed)?;
            at += rest.len() - after.len();
            token = after.get(..token_len).ok_or(malformed)?;
            at += token_len;
            rest = after.get(token_len..).ok_or(malformed)?;
        }
        let (length, after) = varint::read(rest).ok_or(malformed)?;
        at += rest.len() - after.len();
        let length = usize::try_from(length).map_err(|_| malformed)?;
        let len = at.checked_add(length).ok_or(malformed)?;
        if len > datagram.len() {
            return Err(malformed);
        }
        Header {
            kind,
            dcid,
            scid,
            token,
            pn_offset: at,
            len,
        }
    };
    // The fixed bit, and room for the header protection sample.
    if first & 0x40 == 0 || header.pn_offset + PN_LEN + SAMPLE_LEN > header.len {
        return Err(malformed);
    }
    Ok(header)
}

/// Recover a full packet number from its truncated form (RFC 9000,
/// appendix A.3). `largest` is the largest number received so far in the
/// same packet number space.
#[must_use]
pub fn decode_packet_number(largest: Option<u64>, truncated: u64, bits: u32) -> u64 {
    let expected = largest.map_or(0, |n| n + 1);
    let window = 1u64 << bits;
    let half = window / 2;
    let candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate < (1 << 62) - window {
        candidate + window
    } else if candidate > expected + half && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}

/// A packet whose protection has been removed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The full packet number.
    pub packet_number: u64,
    /// Where the frames are within the packet.
    pub payload: Range<usize>,
    /// The key phase bit of a short header.
    pub key_phase: bool,
}

/// Remove header and packet protection from `packet`, in place. `packet`
/// must be exactly the bytes `header` describes, and `largest` the
/// largest packet number received so far in its space.
///
/// `update` serves key updates (RFC 9001, section 6): the packet key
/// that follows `keys` and the key phase `keys` belongs to. A short
/// header packet of the other phase is opened with that next key, and
/// the caller, seeing the other phase in [`Opened::key_phase`], makes the
/// next keys current.
///
/// # Errors
/// If the packet is not authentic, or is authentic but invalid. On
/// failure the bytes of `packet` are left scrambled.
pub fn open(
    packet: &mut [u8],
    header_len: usize,
    is_long: bool,
    keys: &Keys,
    largest: Option<u64>,
    update: Option<(&dyn PacketKey, bool)>,
) -> Result<Opened, PacketError> {
    let malformed = PacketError::Malformed;
    let (head, rest) = packet.split_at_mut_checked(header_len).ok_or(malformed)?;
    let (pn_bytes, sample) = rest.split_at_mut_checked(PN_LEN).ok_or(malformed)?;
    let sample = sample.get(..SAMPLE_LEN).ok_or(malformed)?;
    let first = head.first_mut().ok_or(malformed)?;
    // Unmasks the first byte and as many packet number bytes as it says.
    keys.header
        .decrypt_in_place(sample, first, pn_bytes)
        .map_err(|_| malformed)?;
    let first = *first;
    let pn_len = usize::from(first & 3) + 1;
    let truncated = pn_bytes
        .iter()
        .take(pn_len)
        .fold(0u64, |n, &byte| (n << 8) | u64::from(byte));
    let packet_number = decode_packet_number(largest, truncated, 8 * pn_len as u32);

    let (head, payload) = packet
        .split_at_mut_checked(header_len + pn_len)
        .ok_or(malformed)?;
    let key_phase = !is_long && first & 0x04 != 0;
    let packet_key = match update {
        Some((next, phase)) if !is_long && phase != key_phase => next,
        _ => keys.packet.as_ref(),
    };
    let plaintext = packet_key
        .decrypt_in_place(packet_number, head, payload)
        .map_err(|_| PacketError::Authentication)?;
    let reserved = if is_long { 0x0c } else { 0x18 };
    if first & reserved != 0 {
        return Err(PacketError::ReservedBits);
    }
    let start = header_len + pn_len;
    Ok(Opened {
        packet_number,
        payload: start..start + plaintext.len(),
        key_phase,
    })
}

impl Header<'_> {
    /// The length of the header up to the packet number: what
    /// [`open`] needs as `header_len`.
    #[must_use]
    pub fn pn_offset(&self) -> usize {
        self.pn_offset
    }
}

/// A packet being written: its header is in the buffer and its frames
/// are being appended. Finish it with [`finish`].
#[derive(Clone, Copy, Debug)]
pub struct Building {
    start: usize,
    pn_offset: usize,
    is_long: bool,
}

/// Begin an Initial or Handshake packet at the end of `out`. Frames are
/// appended next, then [`finish`] is called.
#[must_use]
pub fn begin_long(out: &mut Vec<u8>, kind: Kind, dcid: &[u8], scid: &[u8]) -> Building {
    let start = out.len();
    let kind_bits: u8 = if kind == Kind::Initial { 0 } else { 2 };
    out.push(0xc0 | (kind_bits << 4) | (PN_LEN as u8 - 1));
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    // Connection IDs are at most 20 bytes.
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if kind == Kind::Initial {
        out.push(0); // A server's Initial carries no token.
    }
    out.extend_from_slice(&[0x40, 0]); // The length, filled in by `finish`.
    let pn_offset = out.len();
    out.extend_from_slice(&[0; PN_LEN]);
    Building {
        start,
        pn_offset,
        is_long: true,
    }
}

/// Begin a short-header packet at the end of `out`.
#[must_use]
pub fn begin_short(out: &mut Vec<u8>, dcid: &[u8], key_phase: bool) -> Building {
    let start = out.len();
    out.push(0x40 | (u8::from(key_phase) << 2) | (PN_LEN as u8 - 1));
    out.extend_from_slice(dcid);
    let pn_offset = out.len();
    out.extend_from_slice(&[0; PN_LEN]);
    Building {
        start,
        pn_offset,
        is_long: false,
    }
}

/// The largest payload a long-header packet can carry, set by the
/// two-byte length this implementation writes.
pub const MAX_LONG_PAYLOAD: usize = 0x3fff - PN_LEN - TAG_LEN;

/// Protect the packet begun with `building`, whose frames are everything
/// appended to `out` since. A long-header payload must not exceed
/// [`MAX_LONG_PAYLOAD`].
pub fn finish(out: &mut Vec<u8>, building: Building, packet_number: u64, keys: &Keys) {
    let Building {
        start,
        pn_offset,
        is_long,
    } = building;
    let payload_start = pn_offset + PN_LEN;
    let payload_len = out.len().saturating_sub(payload_start);
    if is_long {
        let length = (PN_LEN + payload_len + TAG_LEN).min(0x3fff) as u16 | 0x4000;
        if let Some(slot) = out.get_mut(pn_offset - 2..pn_offset) {
            slot.copy_from_slice(&length.to_be_bytes());
        }
    }
    if let Some(slot) = out.get_mut(pn_offset..payload_start) {
        slot.copy_from_slice(&(packet_number as u32).to_be_bytes());
    }
    // The header is authenticated with the payload, which is encrypted
    // in place; the tag follows it.
    let split = payload_start.min(out.len());
    let (head, payload) = out.split_at_mut(split);
    let header = head.get(start..).unwrap_or(&[]);
    let Ok(tag) = keys.packet.encrypt_in_place(packet_number, header, payload) else {
        // Only a nonsensical key can fail; send nothing rather than
        // plaintext.
        out.truncate(start);
        return;
    };
    out.extend_from_slice(tag.as_ref());

    let (head, sample) = out.split_at_mut(split);
    let sample = sample.get(..SAMPLE_LEN).unwrap_or(&[]);
    let (head, pn_bytes) = head.split_at_mut(pn_offset.min(head.len()));
    if let Some(first) = head.get_mut(start) {
        if keys
            .header
            .encrypt_in_place(sample, first, pn_bytes)
            .is_err()
        {
            out.truncate(start);
        }
    }
}
