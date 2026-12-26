//! The kinetio side of kinetio-http: listeners, connection drivers and the
//! server. This is the only kinetio-http crate that performs I/O.
//!
//! One server instance runs on every core. Each core accepts on its own
//! `SO_REUSEPORT` listener and owns its connections outright, so nothing on
//! the request path is shared between threads. Where the kernel gives every
//! connection to one listener (macOS, FreeBSD), that core hands them out
//! evenly as they open.

#![forbid(unsafe_code)]

mod client;
mod client_conn;
mod conn;
mod date;
mod h1_stream;
mod h2;
mod h2_client;
#[cfg(feature = "http3")]
mod h3;
mod io;
mod layer;
mod proxy;
mod server;
mod spread;
mod tls;
#[cfg(feature = "tls")]
mod tls_stream;

pub use client::{Client, ClientBuilder, ClientError, ClientResponse, RequestBuilder};
pub use client_conn::{ClientConn, ConnError, ConnResponse};
pub use h2_client::{Http2Client, Http2Stream};
#[cfg(feature = "http3")]
pub use h3::serve_h3_on;
pub use layer::{Timeout, TimeoutService};
pub use proxy::{Proxies, Proxy};
#[cfg(feature = "tls")]
pub use server::serve_tls_on;
pub use server::{serve_on, Config, Server, Shutdown};
pub use tls::ClientConfig;

/// Timers on the current core's runtime.
pub mod time {
    pub use kinetio::time::{sleep, timeout, Elapsed};
}
