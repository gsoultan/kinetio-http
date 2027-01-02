//! TLS for kinetio-http, provided by [rustls] with the *aws-lc-rs* cryptography
//! provider. This crate holds no cryptography of its own: it adapts
//! rustls to the buffer-in, buffer-out shape the rest of kinetio-http uses,
//! and stays free of I/O.
//!
//! TLS 1.3 and TLS 1.2 are spoken, with the cipher suites, key exchange
//! groups and certificate types (ECDSA, Ed25519, RSA) rustls enables by
//! default, on both sides: [`ServerConfig`] for serving and
//! [`ClientConfig`] for connecting.

#![forbid(unsafe_code)]

mod config;
mod conn;
mod hello;

pub use config::{Choice, ClientConfig, ConfigError, ServerConfig};
pub use conn::{describe, Connection};
pub use hello::{Hello, Malformed};
/// rustls itself, for what this wrapper does not cover.
pub use rustls;
/// Why a connection failed.
pub use rustls::Error;
