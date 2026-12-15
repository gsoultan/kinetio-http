//! The kinetio side of tachyon: listeners, connection drivers and the
//! server. This is the only tachyon crate that performs I/O.
//!
//! One server instance runs on every core. Each core accepts on its own
//! `SO_REUSEPORT` listener and owns its connections outright, so nothing on
//! the request path is shared between threads.

#![forbid(unsafe_code)]

mod conn;
mod date;
mod server;

pub use server::{serve_on, Config, Server, Shutdown};
