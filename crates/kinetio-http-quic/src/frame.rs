//! Frames (RFC 9000, section 19): reading the ones a client may send and
//! writing the ones a server sends.

use crate::varint;

/// Transport error codes (RFC 9000, section 20.1).
pub mod error {
    #![allow(missing_docs)]
    pub const NO_ERROR: u64 = 0x00;
    pub const INTERNAL_ERROR: u64 = 0x01;
    pub const FLOW_CONTROL_ERROR: u64 = 0x03;
    pub const STREAM_LIMIT_ERROR: u64 = 0x04;
    pub const STREAM_STATE_ERROR: u64 = 0x05;
    pub const FINAL_SIZE_ERROR: u64 = 0x06;
    pub const FRAME_ENCODING_ERROR: u64 = 0x07;
    pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
    pub const CONNECTION_ID_LIMIT_ERROR: u64 = 0x09;
    pub const PROTOCOL_VIOLATION: u64 = 0x0a;
    pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
    /// Added to a TLS alert code to report a handshake failure.
    pub const CRYPTO_ERROR: u64 = 0x0100;
}

/// One frame, borrowing its data from the packet it came in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Bytes that only take up room.
    Padding,
    /// Asks for an acknowledgement and nothing else.
    Ping,
    /// Acknowledges packets. `ranges` is the encoded list of gaps and
    /// ranges after the first; read it with [`AckRanges`].
    Ack {
        /// The largest packet number acknowledged.
        largest: u64,
        /// How long the peer held the acknowledgement, unscaled.
        delay: u64,
        /// How many packets before `largest` are also acknowledged.
        first_range: u64,
        /// How many (gap, range) pairs follow.
        range_count: u64,
        /// The encoded pairs.
        ranges: &'a [u8],
    },
    /// The peer abandons sending on a stream.
    ResetStream {
        /// The stream.
        id: u64,
        /// The application's reason.
        code: u64,
        /// How many bytes the stream had in all.
        final_size: u64,
    },
    /// The peer no longer wants what we send on a stream.
    StopSending {
        /// The stream.
        id: u64,
        /// The application's reason.
        code: u64,
    },
    /// Handshake bytes.
    Crypto {
        /// Where they belong in the handshake stream of this level.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
    },
    /// An address validation token; only servers send it.
    NewToken,
    /// Stream bytes.
    Stream {
        /// The stream.
        id: u64,
        /// Where they belong in the stream.
        offset: u64,
        /// The bytes.
        data: &'a [u8],
        /// Whether the stream ends after them.
        fin: bool,
    },
    /// Raises the limit on all stream data together.
    MaxData(u64),
    /// Raises the limit on one stream's data.
    MaxStreamData {
        /// The stream.
        id: u64,
        /// The new limit.
        limit: u64,
    },
    /// Raises the limit on how many streams we may open.
    MaxStreams {
        /// Whether the limit is for bidirectional streams.
        bidirectional: bool,
        /// The new limit.
        limit: u64,
    },
    /// The peer has data it may not send: informational.
    Blocked,
    /// Offers another connection ID to address the peer by.
    NewConnectionId {
        /// Its sequence number.
        sequence: u64,
        /// IDs with lower sequence numbers should be retired.
        retire_prior_to: u64,
        /// The ID.
        id: &'a [u8],
        /// Its stateless reset token.
        reset_token: &'a [u8],
    },
    /// The peer will no longer use one of our connection IDs.
    RetireConnectionId(u64),
    /// Must be echoed in a PATH_RESPONSE.
    PathChallenge([u8; 8]),
    /// Answers a PATH_CHALLENGE.
    PathResponse([u8; 8]),
    /// The peer is closing the connection.
    ConnectionClose {
        /// The error code.
        code: u64,
        /// Whether the code is the application's (frame type 0x1d).
        application: bool,
        /// A human-readable reason.
        reason: &'a [u8],
    },
    /// The handshake is confirmed; only servers send it.
    HandshakeDone,
}

impl Frame<'_> {
    /// Whether receiving this frame obliges the receiver to acknowledge
    /// its packet.
    #[must_use]
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Padding | Frame::Ack { .. } | Frame::ConnectionClose { .. }
        )
    }
}

/// A frame could not be decoded: a connection error
/// (`FRAME_ENCODING_ERROR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameError;

fn int(data: &mut &[u8]) -> Result<u64, FrameError> {
    let (value, rest) = varint::read(data).ok_or(FrameError)?;
    *data = rest;
    Ok(value)
}

fn bytes<'a>(data: &mut &'a [u8], len: u64) -> Result<&'a [u8], FrameError> {
    let len = usize::try_from(len).map_err(|_| FrameError)?;
    let (head, rest) = data.split_at_checked(len).ok_or(FrameError)?;
    *data = rest;
    Ok(head)
}

/// Read one frame from the front of `data`, advancing it.
///
/// # Errors
/// If the frame is truncated or of an unknown type.
pub fn read<'a>(data: &mut &'a [u8]) -> Result<Frame<'a>, FrameError> {
    let kind = int(data)?;
    Ok(match kind {
        0x00 => Frame::Padding,
        0x01 => Frame::Ping,
        0x02 | 0x03 => {
            let largest = int(data)?;
            let delay = int(data)?;
            let range_count = int(data)?;
            let first_range = int(data)?;
            let start = *data;
            for _ in 0..range_count {
                int(data)?;
                int(data)?;
            }
            let ranges = start.get(..start.len() - data.len()).ok_or(FrameError)?;
            if kind == 0x03 {
                // ECN counts, which this implementation does not use.
                for _ in 0..3 {
                    int(data)?;
                }
            }
            Frame::Ack {
                largest,
                delay,
                first_range,
                range_count,
                ranges,
            }
        }
        0x04 => Frame::ResetStream {
            id: int(data)?,
            code: int(data)?,
            final_size: int(data)?,
        },
        0x05 => Frame::StopSending {
            id: int(data)?,
            code: int(data)?,
        },
        0x06 => {
            let offset = int(data)?;
            let len = int(data)?;
            Frame::Crypto {
                offset,
                data: bytes(data, len)?,
            }
        }
        0x07 => {
            let len = int(data)?;
            bytes(data, len)?;
            Frame::NewToken
        }
        0x08..=0x0f => {
            let id = int(data)?;
            let offset = if kind & 0x04 != 0 { int(data)? } else { 0 };
            let payload = if kind & 0x02 != 0 {
                let len = int(data)?;
                bytes(data, len)?
            } else {
                // Without a length the frame runs to the end of the packet.
                std::mem::take(data)
            };
            Frame::Stream {
                id,
                offset,
                data: payload,
                fin: kind & 0x01 != 0,
            }
        }
        0x10 => Frame::MaxData(int(data)?),
        0x11 => Frame::MaxStreamData {
            id: int(data)?,
            limit: int(data)?,
        },
        0x12 | 0x13 => Frame::MaxStreams {
            bidirectional: kind == 0x12,
            limit: int(data)?,
        },
        0x14 | 0x16 | 0x17 => {
            int(data)?;
            Frame::Blocked
        }
        0x15 => {
            int(data)?;
            int(data)?;
            Frame::Blocked
        }
        0x18 => {
            let sequence = int(data)?;
            let retire_prior_to = int(data)?;
            let len = u64::from(*bytes(data, 1)?.first().ok_or(FrameError)?);
            if !(1..=20).contains(&len) || retire_prior_to > sequence {
                return Err(FrameError);
            }
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id: bytes(data, len)?,
                reset_token: bytes(data, 16)?,
            }
        }
        0x19 => Frame::RetireConnectionId(int(data)?),
        0x1a => Frame::PathChallenge(bytes(data, 8)?.try_into().map_err(|_| FrameError)?),
        0x1b => Frame::PathResponse(bytes(data, 8)?.try_into().map_err(|_| FrameError)?),
        0x1c | 0x1d => {
            let code = int(data)?;
            if kind == 0x1c {
                int(data)?; // The type of the frame that caused it.
            }
            let len = int(data)?;
            Frame::ConnectionClose {
                code,
                application: kind == 0x1d,
                reason: bytes(data, len)?,
            }
        }
        0x1e => Frame::HandshakeDone,
        _ => return Err(FrameError),
    })
}

/// Iterates over the packet number ranges an ACK frame acknowledges,
/// from the highest down, as inclusive `(smallest, largest)` pairs.
#[derive(Clone, Debug)]
pub struct AckRanges<'a> {
    /// The smallest number of the range just yielded.
    smallest: u64,
    first: Option<(u64, u64)>,
    rest: &'a [u8],
}

impl<'a> AckRanges<'a> {
    /// The ranges of an ACK frame's fields, or `None` if they describe
    /// packet numbers below zero.
    #[must_use]
    pub fn new(largest: u64, first_range: u64, ranges: &'a [u8]) -> Option<AckRanges<'a>> {
        let smallest = largest.checked_sub(first_range)?;
        Some(AckRanges {
            smallest,
            first: Some((smallest, largest)),
            rest: ranges,
        })
    }
}

impl Iterator for AckRanges<'_> {
    /// `Err` when the frame describes a range below zero.
    type Item = Result<(u64, u64), FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(first) = self.first.take() {
            return Some(Ok(first));
        }
        if self.rest.is_empty() {
            return None;
        }
        let range = (|| {
            let gap = int(&mut self.rest)?;
            let len = int(&mut self.rest)?;
            // The next range ends gap + 2 below the last one's start.
            let largest = self
                .smallest
                .checked_sub(gap)
                .and_then(|n| n.checked_sub(2))
                .ok_or(FrameError)?;
            let smallest = largest.checked_sub(len).ok_or(FrameError)?;
            self.smallest = smallest;
            Ok((smallest, largest))
        })();
        if range.is_err() {
            self.rest = &[];
        }
        Some(range)
    }
}

/// Append a CRYPTO frame.
pub fn write_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(0x06);
    varint::write(out, offset);
    varint::write(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// The most a STREAM frame's header can take: type, ID, offset, length.
pub const STREAM_OVERHEAD: usize = 1 + 8 + 8 + 2;

/// The bytes a STREAM frame adds around up to 16383 bytes of data.
pub fn stream_overhead(id: u64, offset: u64) -> usize {
    1 + varint::len(id) + varint::len(offset) + 2
}

/// Append a STREAM frame with explicit offset and length.
pub fn write_stream(out: &mut Vec<u8>, id: u64, offset: u64, data: &[u8], fin: bool) {
    out.push(0x0e | u8::from(fin));
    varint::write(out, id);
    varint::write(out, offset);
    varint::write(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// Append an ACK frame for `ranges`, inclusive `(smallest, largest)`
/// pairs from the highest down, which must not be empty, touch or
/// overlap.
pub fn write_ack(out: &mut Vec<u8>, delay: u64, ranges: &[(u64, u64)]) {
    let Some((&(smallest, largest), rest)) = ranges.split_first() else {
        return;
    };
    out.push(0x02);
    varint::write(out, largest);
    varint::write(out, delay);
    varint::write(out, rest.len() as u64);
    varint::write(out, largest - smallest);
    let mut previous = smallest;
    for &(smallest, largest) in rest {
        varint::write(out, previous - largest - 2);
        varint::write(out, largest - smallest);
        previous = smallest;
    }
}

/// Append a CONNECTION_CLOSE frame.
pub fn write_close(out: &mut Vec<u8>, code: u64, application: bool, reason: &[u8]) {
    out.push(if application { 0x1d } else { 0x1c });
    varint::write(out, code);
    if !application {
        out.push(0); // No particular frame type to blame.
    }
    varint::write(out, reason.len() as u64);
    out.extend_from_slice(reason);
}

/// Append a frame that is a type and one or two integers.
pub fn write_simple(out: &mut Vec<u8>, kind: u8, fields: &[u64]) {
    out.push(kind);
    for &field in fields {
        varint::write(out, field);
    }
}

/// Frame types written with [`write_simple`].
pub mod kind {
    #![allow(missing_docs)]
    pub const PING: u8 = 0x01;
    pub const RESET_STREAM: u8 = 0x04;
    pub const STOP_SENDING: u8 = 0x05;
    pub const MAX_DATA: u8 = 0x10;
    pub const MAX_STREAM_DATA: u8 = 0x11;
    pub const MAX_STREAMS_BIDI: u8 = 0x12;
    pub const MAX_STREAMS_UNI: u8 = 0x13;
    pub const RETIRE_CONNECTION_ID: u8 = 0x19;
    pub const HANDSHAKE_DONE: u8 = 0x1e;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(mut data: &[u8]) -> Result<Vec<Frame<'_>>, FrameError> {
        let mut frames = Vec::new();
        while !data.is_empty() {
            frames.push(read(&mut data)?);
        }
        Ok(frames)
    }

    #[test]
    fn written_frames_read_back() {
        let mut out = Vec::new();
        write_crypto(&mut out, 70_000, b"hello");
        write_stream(&mut out, 4, 1 << 40, b"data", true);
        write_stream(&mut out, 8, 0, b"", false);
        write_ack(&mut out, 25, &[(90, 100), (50, 60), (7, 7), (0, 2)]);
        write_close(&mut out, 0x0a, false, b"bad");
        write_close(&mut out, 0x101, true, b"");
        write_simple(&mut out, kind::MAX_STREAM_DATA, &[4, 9000]);
        write_simple(&mut out, kind::HANDSHAKE_DONE, &[]);
        out.extend_from_slice(&[0, 0, 1]);

        let frames = read_all(&out).unwrap_or_default();
        assert_eq!(frames.len(), 11);
        assert_eq!(
            frames.first(),
            Some(&Frame::Crypto {
                offset: 70_000,
                data: b"hello"
            })
        );
        assert_eq!(
            frames.get(1),
            Some(&Frame::Stream {
                id: 4,
                offset: 1 << 40,
                data: b"data",
                fin: true
            })
        );
        let Some(Frame::Ack {
            largest,
            delay,
            first_range,
            ranges,
            ..
        }) = frames.get(3)
        else {
            panic!("not an ack: {frames:?}");
        };
        assert_eq!((*largest, *delay), (100, 25));
        let ranges: Vec<_> = AckRanges::new(*largest, *first_range, ranges)
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(
            ranges,
            [Ok((90, 100)), Ok((50, 60)), Ok((7, 7)), Ok((0, 2))]
        );
        assert_eq!(
            frames.get(4),
            Some(&Frame::ConnectionClose {
                code: 0x0a,
                application: false,
                reason: b"bad"
            })
        );
        assert_eq!(
            frames.get(6),
            Some(&Frame::MaxStreamData { id: 4, limit: 9000 })
        );
        assert_eq!(frames.get(7), Some(&Frame::HandshakeDone));
        assert_eq!(frames.last(), Some(&Frame::Ping));
    }

    #[test]
    fn stream_frame_shapes() {
        // No offset, no length: the data runs to the end of the packet.
        assert_eq!(
            read_all(&[0x08, 4, b'a', b'b']),
            Ok(vec![Frame::Stream {
                id: 4,
                offset: 0,
                data: b"ab",
                fin: false
            }])
        );
        // Offset and FIN, no length.
        assert_eq!(
            read_all(&[0x0d, 4, 9, b'z']),
            Ok(vec![Frame::Stream {
                id: 4,
                offset: 9,
                data: b"z",
                fin: true
            }])
        );
    }

    #[test]
    fn malformed_frames_are_refused() {
        // Unknown type, truncated fields, lengths past the end.
        for bad in [
            &[0x1f][..],
            &[0x21],
            &[0x06, 0],
            &[0x06, 0, 5, 1, 2],
            &[0x0a, 4, 9, 1],
            &[0x02, 5, 0, 1, 0],
            &[0x04, 1, 2],
            &[0x18, 1, 0, 0],
            &[0x18, 1, 0, 21],
            &[0x18, 1, 2, 4, 1, 2, 3, 4],
            &[0x1a, 1, 2, 3],
            &[0x1c, 1, 0, 9, b'x'],
        ] {
            assert_eq!(read_all(bad), Err(FrameError), "{bad:02x?}");
        }
        // An ACK whose ranges run below zero.
        assert!(AckRanges::new(3, 4, &[]).is_none());
        let below: Vec<_> = AckRanges::new(10, 2, &[7, 0])
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(below, [Ok((8, 10)), Err(FrameError)]);
    }
}
