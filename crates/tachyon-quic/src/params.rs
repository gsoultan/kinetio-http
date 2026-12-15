//! Transport parameters (RFC 9000, section 18): what each end tells the
//! other about its limits, inside the TLS handshake.

use crate::varint;

mod id {
    pub(super) const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub(super) const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub(super) const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub(super) const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub(super) const INITIAL_MAX_DATA: u64 = 0x04;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub(super) const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub(super) const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub(super) const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub(super) const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub(super) const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub(super) const MAX_ACK_DELAY: u64 = 0x0b;
    pub(super) const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub(super) const PREFERRED_ADDRESS: u64 = 0x0d;
    pub(super) const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub(super) const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    pub(super) const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
}

/// The limits one end of a connection declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Milliseconds of silence after which the connection is dropped;
    /// zero for no limit.
    pub max_idle_timeout: u64,
    /// The largest datagram payload this end accepts.
    pub max_udp_payload_size: u64,
    /// Bytes of stream data, over all streams, this end accepts.
    pub initial_max_data: u64,
    /// Per-stream limit for bidirectional streams this end opens.
    pub initial_max_stream_data_bidi_local: u64,
    /// Per-stream limit for bidirectional streams the other end opens.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Per-stream limit for unidirectional streams the other end opens.
    pub initial_max_stream_data_uni: u64,
    /// How many bidirectional streams the other end may open.
    pub initial_max_streams_bidi: u64,
    /// How many unidirectional streams the other end may open.
    pub initial_max_streams_uni: u64,
    /// The power of two ACK delays are divided by on the wire.
    pub ack_delay_exponent: u64,
    /// Milliseconds this end may hold an acknowledgement.
    pub max_ack_delay: u64,
}

impl Default for Limits {
    /// The values the RFC assigns to parameters that are absent.
    fn default() -> Limits {
        Limits {
            max_idle_timeout: 0,
            max_udp_payload_size: 65_527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
        }
    }
}

fn integer(out: &mut Vec<u8>, id: u64, value: u64) {
    varint::write(out, id);
    varint::write(out, varint::len(value) as u64);
    varint::write(out, value);
}

fn bytes(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    varint::write(out, id);
    varint::write(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// Encode a server's parameters: its limits and the connection IDs that
/// let the client check nobody tampered with the first packets.
#[must_use]
pub fn encode_server(limits: &Limits, original_dcid: &[u8], initial_scid: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    bytes(
        &mut out,
        id::ORIGINAL_DESTINATION_CONNECTION_ID,
        original_dcid,
    );
    bytes(&mut out, id::INITIAL_SOURCE_CONNECTION_ID, initial_scid);
    integer(&mut out, id::MAX_IDLE_TIMEOUT, limits.max_idle_timeout);
    integer(
        &mut out,
        id::MAX_UDP_PAYLOAD_SIZE,
        limits.max_udp_payload_size,
    );
    integer(&mut out, id::INITIAL_MAX_DATA, limits.initial_max_data);
    integer(
        &mut out,
        id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
        limits.initial_max_stream_data_bidi_local,
    );
    integer(
        &mut out,
        id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
        limits.initial_max_stream_data_bidi_remote,
    );
    integer(
        &mut out,
        id::INITIAL_MAX_STREAM_DATA_UNI,
        limits.initial_max_stream_data_uni,
    );
    integer(
        &mut out,
        id::INITIAL_MAX_STREAMS_BIDI,
        limits.initial_max_streams_bidi,
    );
    integer(
        &mut out,
        id::INITIAL_MAX_STREAMS_UNI,
        limits.initial_max_streams_uni,
    );
    integer(&mut out, id::ACK_DELAY_EXPONENT, limits.ack_delay_exponent);
    integer(&mut out, id::MAX_ACK_DELAY, limits.max_ack_delay);
    // This server does not follow a client to a new address.
    bytes(&mut out, id::DISABLE_ACTIVE_MIGRATION, &[]);
    out
}

/// The parameters are invalid: a connection error
/// (`TRANSPORT_PARAMETER_ERROR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParameterError;

/// Decode a client's parameters. `client_scid` is the source connection
/// ID of its first packet, which the parameters must repeat.
///
/// # Errors
/// If they are malformed, out of range, repeated, missing the connection
/// ID, or include what only a server may send.
pub fn decode_client(mut data: &[u8], client_scid: &[u8]) -> Result<Limits, ParameterError> {
    let mut limits = Limits::default();
    let mut seen = 0u32;
    let mut scid_matches = false;
    while !data.is_empty() {
        let (id, rest) = varint::read(data).ok_or(ParameterError)?;
        let (len, rest) = varint::read(rest).ok_or(ParameterError)?;
        let len = usize::try_from(len).map_err(|_| ParameterError)?;
        let (value, rest) = rest.split_at_checked(len).ok_or(ParameterError)?;
        data = rest;
        if id <= id::RETRY_SOURCE_CONNECTION_ID {
            if seen & (1 << id) != 0 {
                return Err(ParameterError);
            }
            seen |= 1 << id;
        }
        let number = || match varint::read(value) {
            Some((number, [])) => Ok(number),
            _ => Err(ParameterError),
        };
        match id {
            id::ORIGINAL_DESTINATION_CONNECTION_ID
            | id::STATELESS_RESET_TOKEN
            | id::PREFERRED_ADDRESS
            | id::RETRY_SOURCE_CONNECTION_ID => return Err(ParameterError),
            id::MAX_IDLE_TIMEOUT => limits.max_idle_timeout = number()?,
            id::MAX_UDP_PAYLOAD_SIZE => {
                limits.max_udp_payload_size = number()?;
                if limits.max_udp_payload_size < 1200 {
                    return Err(ParameterError);
                }
            }
            id::INITIAL_MAX_DATA => limits.initial_max_data = number()?,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                limits.initial_max_stream_data_bidi_local = number()?;
            }
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                limits.initial_max_stream_data_bidi_remote = number()?;
            }
            id::INITIAL_MAX_STREAM_DATA_UNI => limits.initial_max_stream_data_uni = number()?,
            id::INITIAL_MAX_STREAMS_BIDI | id::INITIAL_MAX_STREAMS_UNI => {
                let streams = number()?;
                if streams > 1 << 60 {
                    return Err(ParameterError);
                }
                if id == id::INITIAL_MAX_STREAMS_BIDI {
                    limits.initial_max_streams_bidi = streams;
                } else {
                    limits.initial_max_streams_uni = streams;
                }
            }
            id::ACK_DELAY_EXPONENT => {
                limits.ack_delay_exponent = number()?;
                if limits.ack_delay_exponent > 20 {
                    return Err(ParameterError);
                }
            }
            id::MAX_ACK_DELAY => {
                limits.max_ack_delay = number()?;
                if limits.max_ack_delay >= 1 << 14 {
                    return Err(ParameterError);
                }
            }
            id::DISABLE_ACTIVE_MIGRATION => {
                if !value.is_empty() {
                    return Err(ParameterError);
                }
            }
            id::ACTIVE_CONNECTION_ID_LIMIT => {
                if number()? < 2 {
                    return Err(ParameterError);
                }
            }
            id::INITIAL_SOURCE_CONNECTION_ID => scid_matches = value == client_scid,
            // Unknown parameters are ignored, as the RFC requires.
            _ => {}
        }
    }
    if !scid_matches {
        return Err(ParameterError);
    }
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(build: impl FnOnce(&mut Vec<u8>)) -> Result<Limits, ParameterError> {
        let mut data = Vec::new();
        bytes(&mut data, id::INITIAL_SOURCE_CONNECTION_ID, b"client");
        build(&mut data);
        decode_client(&data, b"client")
    }

    #[test]
    fn decodes_what_a_client_sends() {
        let limits = client(|out| {
            integer(out, id::MAX_IDLE_TIMEOUT, 30_000);
            integer(out, id::INITIAL_MAX_DATA, 1 << 20);
            integer(out, id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, 70_000);
            integer(out, id::INITIAL_MAX_STREAM_DATA_UNI, 600);
            integer(out, id::INITIAL_MAX_STREAMS_UNI, 3);
            integer(out, id::ACTIVE_CONNECTION_ID_LIMIT, 4);
            bytes(out, id::DISABLE_ACTIVE_MIGRATION, &[]);
            // An unknown (greased) parameter.
            bytes(out, 31 * 7 + 27, b"grease");
        });
        let expected = Limits {
            max_idle_timeout: 30_000,
            initial_max_data: 1 << 20,
            initial_max_stream_data_bidi_local: 70_000,
            initial_max_stream_data_uni: 600,
            initial_max_streams_uni: 3,
            ..Limits::default()
        };
        assert_eq!(limits, Ok(expected));
    }

    #[test]
    fn refuses_invalid_parameters() {
        // The connection ID is missing or wrong.
        assert_eq!(decode_client(&[], b"client"), Err(ParameterError));
        let mut other = Vec::new();
        bytes(&mut other, id::INITIAL_SOURCE_CONNECTION_ID, b"other");
        assert_eq!(decode_client(&other, b"client"), Err(ParameterError));

        type Build = dyn Fn(&mut Vec<u8>);
        let bad: [&Build; 9] = [
            &|out| bytes(out, id::ORIGINAL_DESTINATION_CONNECTION_ID, b"x"),
            &|out| bytes(out, id::STATELESS_RESET_TOKEN, &[0; 16]),
            &|out| integer(out, id::MAX_UDP_PAYLOAD_SIZE, 1199),
            &|out| integer(out, id::ACK_DELAY_EXPONENT, 21),
            &|out| integer(out, id::MAX_ACK_DELAY, 1 << 14),
            &|out| integer(out, id::ACTIVE_CONNECTION_ID_LIMIT, 1),
            &|out| integer(out, id::INITIAL_MAX_STREAMS_BIDI, (1 << 60) + 1),
            // Repeated, and a value with bytes left over.
            &|out| {
                integer(out, id::INITIAL_MAX_DATA, 1);
                integer(out, id::INITIAL_MAX_DATA, 2);
            },
            &|out| bytes(out, id::INITIAL_MAX_DATA, &[1, 2]),
        ];
        for (i, build) in bad.iter().enumerate() {
            assert_eq!(client(build), Err(ParameterError), "case {i}");
        }
        // Truncated anywhere.
        let mut whole = Vec::new();
        bytes(&mut whole, id::INITIAL_SOURCE_CONNECTION_ID, b"client");
        integer(&mut whole, id::INITIAL_MAX_DATA, 100_000);
        assert!(decode_client(&whole, b"client").is_ok());
        for cut in 1..whole.len() {
            // Eight bytes is the first entry alone: valid by itself.
            if cut == 8 {
                continue;
            }
            let part = whole.get(..cut).unwrap_or(&[]);
            assert_eq!(decode_client(part, b"client"), Err(ParameterError), "{cut}");
        }
    }

    #[test]
    fn server_parameters_are_well_formed() {
        let encoded = encode_server(&Limits::default(), b"original", b"server");
        // Walk the encoding: every entry is an ID, a length and a value.
        let mut data = encoded.as_slice();
        let mut ids = Vec::new();
        while !data.is_empty() {
            let Some((id, rest)) = varint::read(data) else {
                break;
            };
            let Some((len, rest)) = varint::read(rest) else {
                break;
            };
            ids.push(id);
            data = rest.get(len as usize..).unwrap_or(&[]);
        }
        assert_eq!(ids, [0, 15, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    }
}
