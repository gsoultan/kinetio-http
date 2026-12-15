//! HTTP/2 (RFC 9113) and HPACK (RFC 7541), without I/O.
//!
//! [`Connection`] is the server side of one connection: feed it the bytes
//! the peer sent, take requests out, put responses in, and write the bytes
//! it produces.

mod conn;
pub mod frame;
pub mod hpack;

pub use crate::request::RequestBuf;
pub use conn::{Config, Connection, Event};
