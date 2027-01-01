//! Sans-I/O HTTP protocol code.
//!
//! Everything here is a pure function of bytes: no sockets, no clock, no
//! runtime. That keeps the protocol logic testable and fuzzable on its own;
//! `kinetio-http-io` connects it to kinetio.

#![forbid(unsafe_code)]

pub mod date;
pub mod h1;
pub mod h2;
pub mod request;
mod sha1;
pub mod ws;
