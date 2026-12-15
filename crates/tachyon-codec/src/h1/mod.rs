//! HTTP/1.1 (RFC 9110, RFC 9112): request parsing, chunked decoding and
//! response encoding.
//!
//! The parser is strict where leniency enables request smuggling: it rejects
//! bare line feeds, whitespace before a header colon, folded header lines,
//! conflicting `Content-Length` values, and any request that carries both
//! `Content-Length` and `Transfer-Encoding`.

mod chunked;
mod client;
mod encode;
mod parse;

pub use chunked::{decode_chunked, ChunkDecoder, Decoded};
pub use client::{encode_request_head, parse_response_head, ResponseFraming, ResponseHead, Url};
pub use encode::{
    encode_chunk, encode_head, encode_last_chunk, encode_stream_head, encode_upgrade_head, CONTINUE,
};
pub use parse::{parse_head, BodyFraming, Head, Limits, ParseError, MAX_HEADERS};

/// Position of the first CRLF at or after `from`.
fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|p| p + from)
}
