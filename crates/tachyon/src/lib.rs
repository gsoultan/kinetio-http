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

mod router;

pub use router::{routing, MethodRouter, RouteError, Router};
pub use tachyon_core::{
    Body, Header, HeaderList, Headers, IntoResponse, InvalidHeader, Method, Params, Request,
    Response, StatusCode, Version,
};
pub use tachyon_io::{serve_on, Config, Server, Shutdown};
pub use tachyon_service::{service_fn, Layer, Service, ServiceFn};

/// The sans-I/O protocol code, for users who want only the codecs.
pub use tachyon_codec as codec;
