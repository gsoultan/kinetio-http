//! HTTP/3 (RFC 9114) and QPACK (RFC 9204) for tachyon, free of I/O, on
//! top of `tachyon-quic`.

#![forbid(unsafe_code)]

pub mod conn;
pub mod qpack;

pub use conn::{Config, Connection, Event};
