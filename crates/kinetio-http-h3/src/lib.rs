//! HTTP/3 (RFC 9114) and QPACK (RFC 9204) for kinetio-http, free of I/O, on
//! top of `kinetio-http-quic`.

#![forbid(unsafe_code)]

pub mod conn;
pub mod qpack;

pub use conn::{Config, Connection, Event, Streamed};
