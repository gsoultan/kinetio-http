//! kinetio-http: a thread-per-core HTTP framework on the [kinetio] runtime.
//!
//! Every core runs its own copy of the application, so handlers and state
//! need not be `Send`: use `Rc`, `Cell` and `RefCell` freely.
//!
//! ```no_run
//! use kinetio_http::{routing::get, Request, Router, Server};
//!
//! async fn hello(req: Request<'_>) -> String {
//!     format!("hello {}", req.param("name").unwrap_or("world"))
//! }
//!
//! fn main() -> std::io::Result<()> {
//!     Server::bind("127.0.0.1:8080")?
//!         .serve(|_core| Router::new().route("/hello/{name}", get(hello)))
//! }
//! ```
//!
//! # Features
//!
//! None is on by default, and a build without them has no third-party
//! crates.
//!
//! * `tls`: TLS for the server and the clients, by rustls with aws-lc-rs.
//! * `http3`: HTTP/3 over QUIC. Turns on `tls`, which it needs.
//!
//! [kinetio]: https://github.com/gsoultan/kinetio

#![deny(unsafe_code)]

// Lets the derive macros' `::kinetio_http::json` paths resolve inside this crate.
extern crate self as kinetio_http;

mod compression;
pub mod extract;

/// Include the code `kinetio-http-build` generated in `build.rs`: one module
/// per protobuf package, with its messages, enums and services. Use it
/// once, at the root of a module.
#[macro_export]
macro_rules! include_protos {
    () => {
        ::core::include!(::core::concat!(
            ::core::env!("OUT_DIR"),
            "/kinetio_http_protos.rs"
        ));
    };
}
mod router;
pub mod sse;
pub mod ws;

pub use kinetio_http_core::{
    Body, Header, HeaderList, Headers, IntoResponse, InvalidHeader, Method, Params, Request,
    Response, StatusCode, TlsInfo, Version,
};
#[cfg(feature = "http3")]
pub use kinetio_http_io::serve_h3_on;
#[cfg(feature = "tls")]
pub use kinetio_http_io::serve_tls_on;
#[cfg(unix)]
pub use kinetio_http_io::serve_unix_on;
pub use kinetio_http_io::{
    serve_on, Balance, Config, ConnectionLimit, CoreServer, RefusedConnection, Server, Shutdown,
};
pub use router::{routing, MethodRouter, RouteError, Router};

/// An HTTP/1.1 client on the same runtime.
pub mod client {
    pub use kinetio_http_io::{
        Client, ClientBuilder, ClientConn, ClientError, ClientResponse, ConnError, ConnResponse,
        Http2Client, Http2Stream, Proxies, Proxy, RequestBuilder, WebSocketClient, WsConnectError,
        WsError, WsMessage,
    };
}
pub use kinetio_http_service::{service_fn, Layer, Service, ServiceExt, ServiceFn};

/// JSON reading and writing, with `#[derive(ToJson, FromJson)]`.
pub mod json {
    pub use kinetio_http_json::*;
    pub use kinetio_http_macros::{FromJson, ToJson};
}

/// Protocol Buffers, with `#[derive(Message, Enumeration, Oneof)]`.
pub mod protobuf {
    pub use kinetio_http_macros::{Enumeration, Message, Oneof};
    pub use kinetio_http_protobuf::*;
}

/// gRPC: services, the four call shapes, status codes and health checking.
pub mod grpc {
    pub use kinetio_http_grpc::*;
}

/// TLS settings, with the `tls` feature: `ServerConfig` is the certificate
/// and key a server presents, for `Server::with_tls` or `serve_tls_on`,
/// and `ClientConfig` is what a client trusts.
///
/// Without the feature only `ClientConfig` is here, as a type with no
/// values, so that passing `None` for one compiles either way.
pub mod tls {
    pub use kinetio_http_io::ClientConfig;
    #[cfg(feature = "tls")]
    pub use kinetio_http_tls::{Choice, ConfigError, Hello, Malformed, ServerConfig};
}

/// Timers on the current core's runtime.
pub mod time {
    pub use kinetio_http_io::time::*;
}

/// Streamed exchanges: request bodies read as they arrive and responses
/// written in pieces. See [`Service::call_stream`].
pub mod stream {
    pub use kinetio_http_io::write_file;
    pub use kinetio_http_service::stream::{BodyReader, Reset, ResponseWriter};
}

/// Middleware layers.
pub mod layer {
    pub use crate::compression::{Compression, CompressionService};
    pub use kinetio_http_io::{Timeout, TimeoutService};
    pub use kinetio_http_service::layer::*;
}

/// The sans-I/O protocol code, for users who want only the codecs.
pub use kinetio_http_codec as codec;

/// DEFLATE and gzip, for bodies compressed by hand.
pub use kinetio_http_compress as compress;
