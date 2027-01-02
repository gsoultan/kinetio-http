//! The kinetio side of kinetio-http: listeners, connection drivers and the
//! server. This is the only kinetio-http crate that performs I/O.
//!
//! One server instance runs on every core. Each core accepts on its own
//! `SO_REUSEPORT` listener and owns its connections outright, so nothing on
//! the request path is shared between threads. Cores that share a
//! [`Balance`] count their streamed requests where the others see it, and
//! hand whole connections to each other.

#![forbid(unsafe_code)]

mod balance;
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
mod limit;
mod proxy;
mod reader;
mod remote;
mod server;
mod tls;
#[cfg(feature = "tls")]
mod tls_stream;
mod write_file;
mod ws_client;

pub use balance::Balance;
pub use client::{Client, ClientBuilder, ClientError, ClientResponse, RequestBuilder};
pub use client_conn::{ClientConn, ConnError, ConnResponse};
pub use h2_client::{Http2Client, Http2Stream};
#[cfg(feature = "http3")]
pub use h3::serve_h3_on;
pub use layer::{Timeout, TimeoutService};
pub use limit::{ConnectionLimit, RefusedConnection};
pub use proxy::{Proxies, Proxy};
#[cfg(feature = "tls")]
pub use server::serve_tls_on;
#[cfg(unix)]
pub use server::serve_unix_on;
pub use server::{serve_on, Config, CoreServer, Server, Shutdown};
pub use tls::ClientConfig;
pub use write_file::write_file;
pub use ws_client::{WebSocketClient, WsConnectError, WsError, WsMessage};

/// Timers on the current core's runtime.
pub mod time {
    pub use kinetio::time::{sleep, timeout, Elapsed};
}
