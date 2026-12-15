//! A TLS 1.3 server (RFC 8446), written from scratch and free of I/O: the
//! caller feeds it bytes from the network and sends what it produces.
//!
//! **This code has not been audited.** It is tested against OpenSSL and
//! Go's `crypto/tls`, but nobody outside the project has reviewed it. Have
//! it reviewed before trusting it with anything that matters.
//!
//! What it supports is deliberately narrow:
//!
//! - TLS 1.3 only. Older versions are refused.
//! - The `TLS_CHACHA20_POLY1305_SHA256` cipher suite.
//! - X25519 key exchange, including `HelloRetryRequest`.
//! - ECDSA P-256 server certificates.
//! - ALPN and SNI.
//!
//! Not supported: AES-GCM suites, RSA certificates, session resumption,
//! 0-RTT, client certificates.

#![forbid(unsafe_code)]

mod config;
mod conn;
mod wire;

pub use config::{ConfigError, ServerConfig};
pub use conn::{AlertDescription, Error, QuicLevel, QuicSecrets, ServerConnection};
