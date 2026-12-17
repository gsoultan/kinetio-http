//! The axum side of the comparison: the same three routes on tokio's
//! multi-threaded runtime. Usage: axum-server PORT WORKERS

#[path = "../allocs.rs"]
mod allocs;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use axum::extract::Path;
use axum::routing::get;
use axum::serve::ListenerExt;
use axum::{Json, Router};

#[derive(serde::Serialize)]
struct Message {
    message: &'static str,
    id: u64,
}

fn main() -> std::io::Result<()> {
    allocs::start();
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(8081);
    let workers: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(async move {
            let app = Router::new()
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
                );
            // Nagle's algorithm off, as kinetio-http, Go and tonic do: with
            // it on, pipelined responses wait for delayed ACKs (40 ms).
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await?
                .tap_io(|tcp| {
                    let _ = tcp.set_nodelay(true);
                });
            axum::serve(listener, app).await
        })
}
