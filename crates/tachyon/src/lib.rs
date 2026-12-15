//! tachyon: a thread-per-core HTTP framework on the [kinetio] runtime.
//!
//! Every core runs its own copy of the application, so handlers and state
//! need not be `Send`: use `Rc`, `Cell` and `RefCell` freely.
//!
//! ```no_run
//! use tachyon::{routing::get, Request, Router, Server};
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
//! [kinetio]: https://github.com/gsoultan/kinetio

#![deny(unsafe_code)]

// Lets the derive macros' `::tachyon::json` paths resolve inside this crate.
extern crate self as tachyon;

mod compression;
pub mod extract;

/// Include the code `tachyon-build` generated in `build.rs`: one module
/// per protobuf package, with its messages, enums and services. Use it
/// once, at the root of a module.
#[macro_export]
macro_rules! include_protos {
    () => {
        ::core::include!(::core::concat!(
            ::core::env!("OUT_DIR"),
            "/tachyon_protos.rs"
        ));
    };
}
mod router;
pub mod sse;
pub mod ws;

pub use router::{routing, MethodRouter, RouteError, Router};
pub use tachyon_core::{
    Body, Header, HeaderList, Headers, IntoResponse, InvalidHeader, Method, Params, Request,
    Response, StatusCode, Version,
};
pub use tachyon_io::{serve_h3_on, serve_on, serve_tls_on, Config, Server, Shutdown};

/// An HTTP/1.1 client on the same runtime.
pub mod client {
    pub use tachyon_io::{
        Client, ClientBuilder, ClientError, ClientResponse, Http2Client, Http2Stream,
        RequestBuilder,
    };
}
pub use tachyon_service::{service_fn, Layer, Service, ServiceExt, ServiceFn};

/// JSON reading and writing, with `#[derive(ToJson, FromJson)]`.
pub mod json {
    pub use tachyon_json::*;
    pub use tachyon_macros::{FromJson, ToJson};
}

/// Protocol Buffers, with `#[derive(Message, Enumeration, Oneof)]`.
pub mod protobuf {
    pub use tachyon_macros::{Enumeration, Message, Oneof};
    pub use tachyon_protobuf::*;
}

/// gRPC: services, the four call shapes, status codes and health checking.
pub mod grpc {
    pub use tachyon_grpc::*;
}

/// TLS 1.3: the certificate and key a server presents. Pass it to
/// [`Server::with_tls`] or [`serve_tls_on`].
pub mod tls {
    pub use tachyon_tls::{ClientConfig, ConfigError, ServerConfig};
}

/// Timers on the current core's runtime.
pub mod time {
    pub use tachyon_io::time::*;
}

/// Streamed exchanges: request bodies read as they arrive and responses
/// written in pieces. See [`Service::call_stream`].
pub mod stream {
    pub use tachyon_service::stream::{BodyReader, Reset, ResponseWriter};
}

/// Middleware layers.
pub mod layer {
    pub use crate::compression::{Compression, CompressionService};
    pub use tachyon_io::{Timeout, TimeoutService};
    pub use tachyon_service::layer::*;
}

/// The sans-I/O protocol code, for users who want only the codecs.
pub use tachyon_codec as codec;

/// DEFLATE and gzip, for bodies compressed by hand.
pub use tachyon_compress as compress;
