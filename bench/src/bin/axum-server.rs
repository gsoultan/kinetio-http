//! The axum side of the comparison: the same three routes on tokio's
//! multi-threaded runtime, or with `RUNTIME=kinetio` on kinetio, one listener
//! per core (HTTP/1.1 only). Usage: axum-server PORT WORKERS

#[path = "../allocs.rs"]
mod allocs;
#[path = "../on_kinetio.rs"]
mod on_kinetio;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use axum::extract::Path;
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Json, Router};
use hyper_util::service::TowerToHyperService;

#[derive(serde::Serialize)]
struct Message {
    message: &'static str,
    id: u64,
}

fn app() -> Router {
    Router::new()
        .route("/", get(|| async { "Hello, World!" }))
        .route(
            "/json",
            get(|| async {
                Json(Message {
                    message: "Hello, World!",
                    id: 42,
                })
            }),
        )
        .route(
            "/hello/{name}",
            get(|Path(name): Path<String>| async move { format!("Hello, {name}!") }),
        )
}

fn main() -> std::io::Result<()> {
    allocs::start();
    let (port, workers) = on_kinetio::args();
    if on_kinetio::wanted() {
        return on_kinetio::serve(port, workers, || TowerToHyperService::new(app()));
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(async move {
            // Nagle's algorithm off, as kinetio-http, Go and tonic do: with
            // it on, pipelined responses wait for delayed ACKs (40 ms).
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await?
                .tap_io(|tcp| {
                    let _ = tcp.set_nodelay(true);
                });
            axum::serve(listener, app()).await
        })
}
