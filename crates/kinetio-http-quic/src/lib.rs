//! QUIC version 1 (RFC 9000, 9001, 9002), server side, free of I/O. The
//! protocol is written here; all cryptography and the TLS handshake are
//! rustls's.
//!
//! **Work in progress.** What exists so far is the packet layer:
//! variable-length integers, headers, packet numbers, packet protection
//! with rustls's keys, frames and transport parameters.

#![forbid(unsafe_code)]

pub mod conn;
pub mod frame;
pub mod keys;
pub mod packet;
pub mod params;
pub mod ranges;
pub mod recovery;
mod stream;
pub mod varint;
