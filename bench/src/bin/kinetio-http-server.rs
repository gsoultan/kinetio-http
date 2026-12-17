//! The kinetio-http side of the comparison. Usage: kinetio-http-server PORT WORKERS

#[path = "../allocs.rs"]
mod allocs;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use kinetio_http::extract::Json;
use kinetio_http::json::ToJson;
use kinetio_http::routing::get;
use kinetio_http::{Request, Router, Server};

#[derive(ToJson)]
struct Message {
    message: &'static str,
    id: u64,
}

fn main() -> std::io::Result<()> {
    allocs::start();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(8080);
    let workers: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    // TACHYON_IDLE_SPIN_US overrides how long an idle core polls before
    // sleeping; the comparison uses the default.
    let mut config = kinetio_http::Config::default();
    if let Some(us) = std::env::var("TACHYON_IDLE_SPIN_US")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        config.idle_spin = std::time::Duration::from_micros(us);
    }
    Server::bind(("127.0.0.1", port))?
        .config(config)
        .workers(workers)
        .serve(|_core| {
            Router::new()
                .route("/", get(async |_: Request<'_>| "Hello, World!"))
                .route(
                    "/json",
                    get(async |_: Request<'_>| {
                        Json(Message {
                            message: "Hello, World!",
                            id: 42,
                        })
                    }),
                )
                .route(
                    "/hello/{name}",
                    get(async |req: Request<'_>| {
                        format!("Hello, {}!", req.param("name").unwrap_or("world"))
                    }),
                )
        })
}
