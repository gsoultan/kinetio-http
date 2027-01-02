//! HTTP types shared by every kinetio-http crate.
//!
//! Nothing here performs I/O or depends on a runtime. A [`Request`] is a
//! borrowed view into the connection's read buffer, so building one allocates
//! nothing; a [`Response`] is owned and keeps a few headers inline.

#![forbid(unsafe_code)]

mod header;
mod method;
pub mod pool;
mod queue;
mod request;
mod response;
mod status;
mod tls;
pub mod uri;

pub use header::{Header, HeaderIndex, HeaderIter, Headers};
pub use method::Method;
pub use queue::Queue;
pub use request::{Params, Request};
pub use response::{Body, HeaderList, IntoResponse, InvalidHeader, Response};
pub use status::StatusCode;
pub use tls::TlsInfo;

/// The HTTP version of a message.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[non_exhaustive]
pub enum Version {
    /// HTTP/1.0
    Http10,
    /// HTTP/1.1
    Http11,
    /// HTTP/2
    Http2,
    /// HTTP/3
    Http3,
}

/// Whether `b` may appear in a header name or method (RFC 9110 `tchar`).
#[must_use]
pub const fn is_token_byte(b: u8) -> bool {
    matches!(b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' |
        b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

/// Whether `b` may appear in a header value: visible ASCII, space, tab, or
/// obs-text. Control characters (including CR, LF and NUL) are rejected.
#[must_use]
pub const fn is_value_byte(b: u8) -> bool {
    b == b'\t' || (b >= 0x20 && b != 0x7f)
}
