//! hyper alone, without a framework, serving the same three routes.
//! Usage: hyper-server PORT WORKERS
//!
//! `RUNTIME=tokio` (the default) runs it on tokio's multi-threaded runtime,
//! `RUNTIME=kinetio` on kinetio, one listener per core.

#[path = "../allocs.rs"]
mod allocs;
#[path = "../on_kinetio.rs"]
mod on_kinetio;

#[global_allocator]
static ALLOC: allocs::Counting = allocs::Counting;

use std::convert::Infallible;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CONTENT_TYPE};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};

#[derive(serde::Serialize)]
struct Message {
    message: &'static str,
    id: u64,
}

async fn handle(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path();
    let (kind, body) = if path == "/" {
        (
            "text/plain; charset=utf-8",
            Bytes::from_static(b"Hello, World!"),
        )
    } else if path == "/json" {
        let message = Message {
            message: "Hello, World!",
            id: 42,
        };
        (
            "application/json",
            serde_json::to_vec(&message).expect("plain data").into(),
        )
    } else if let Some(name) = path.strip_prefix("/hello/") {
        (
            "text/plain; charset=utf-8",
            format!("Hello, {name}!").into(),
        )
    } else {
        let mut response = Response::new(Full::default());
        *response.status_mut() = StatusCode::NOT_FOUND;
        return Ok(response);
    };
    let mut response = Response::new(Full::new(body));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    Ok(response)
}

fn main() -> std::io::Result<()> {
    allocs::start();
    let (port, workers) = on_kinetio::args();
    if on_kinetio::wanted() {
        return on_kinetio::serve(port, workers, || service_fn(handle));
    }
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
            loop {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service_fn(handle))
                        .await;
                });
            }
        })
}
