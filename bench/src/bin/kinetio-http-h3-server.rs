//! The HTTP/3 server for `h3-load`. Usage: kinetio-http-h3-server PORT
//!
//! HTTP/3 runs on one core, so one worker is enough.

use std::sync::Arc;

use kinetio_http::routing::{get, post};
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Request, Response, Router, Server, StatusCode};

static BIG: [u8; 1 << 20] = [b'x'; 1 << 20];

// The tests' certificate, for `localhost`.
const CERTIFICATE: &str = include_str!("../../../crates/kinetio-http-tls/tests/fixtures/cert.pem");
const KEY: &str = include_str!("../../../crates/kinetio-http-tls/tests/fixtures/pkcs8.pem");

fn main() -> std::io::Result<()> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(8443);
    let tls = ServerConfig::from_pem(CERTIFICATE, KEY).map_err(std::io::Error::other)?;
    // TACHYON_IDLE_SPIN_US=0 makes the CPU time what the work costs, without
    // the polling of an idle core.
    let mut config = kinetio_http::Config::default();
    if let Some(us) = std::env::var("TACHYON_IDLE_SPIN_US")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.idle_spin = std::time::Duration::from_micros(us);
    }
    // BENCH_ADDR serves another interface, for load through a virtual one.
    let host = std::env::var("BENCH_ADDR").unwrap_or_else(|_| "127.0.0.1".into());
    Server::bind((host.as_str(), port))?
        .config(config)
        .workers(1)
        .with_tls(Arc::new(tls))
        .with_http3()
        .serve(|_core| {
            Router::new()
                .route("/", get(async |_: Request<'_>| "Hello, World!"))
                .route(
                    "/big",
                    get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&BIG[..])),
                )
                .route(
                    "/upload",
                    post(async |req: Request<'_>| req.body().len().to_string()),
                )
        })
}
