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
mod scan;

pub use chunked::{decode_chunked, ChunkDecoder, ChunkedBody, Decoded};
pub use client::{encode_request_head, parse_response_head, ResponseFraming, ResponseHead, Url};
pub use encode::{
    encode_chunk, encode_head, encode_last_chunk, encode_stream_head, encode_upgrade_head, CONTINUE,
};
use scan::find_crlf;

pub use parse::{parse_head, BodyFraming, Head, Limits, ParseError, MAX_HEADERS};
pub use scan::find_head_end;
