//! HTTP/2 (RFC 9113) and HPACK (RFC 7541), without I/O.
//!
//! [`Connection`] is the server side of one connection: feed it the bytes
//! the peer sent, take requests out, put responses in, and write the bytes
//! it produces. [`ClientConnection`] is the client side.

mod client;
mod conn;
pub mod frame;
pub mod hpack;

pub use crate::request::RequestBuf;
pub use client::{ClientConfig, ClientConnection, ClientEvent, OpenError, RequestHead};
pub use conn::{Config, Connection, Event};
