//! QUIC version 1 (RFC 9000, 9001, 9002), server side, written from
//! scratch and free of I/O.
//!
//! **Work in progress and not audited.** What exists so far is the packet
//! layer: variable-length integers, headers, packet numbers, and packet
//! and header protection for the Initial keys and for both TLS cipher
//! suites QUIC is used with here.

#![forbid(unsafe_code)]

pub mod frame;
pub mod keys;
pub mod packet;
pub mod params;
pub mod ranges;
pub mod varint;
