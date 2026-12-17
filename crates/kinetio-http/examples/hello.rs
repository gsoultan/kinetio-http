//! A small server: `cargo run --release --example hello`, then
//! `curl -i localhost:8080/hello/world`.

use std::cell::Cell;
use std::rc::Rc;

use kinetio_http::routing::{get, post};
use kinetio_http::{Request, Response, Router, Server, StatusCode};

fn main() -> std::io::Result<()> {
    Server::bind("0.0.0.0:8080")?.serve(|core| {
        // Built once on each core, so plain `Rc<Cell>` state is fine.
        let hits = Rc::new(Cell::new(0u64));

        Router::new()
            .route("/", get(async |_req: Request<'_>| "Hello, World!"))
            .route(
                "/hello/{name}",
                get(async |req: Request<'_>| {
                    format!("Hello, {}!", req.param("name").unwrap_or("stranger"))
                }),
            )
            .route(
                "/hits",
                get(async move |_req: Request<'_>| {
                    hits.set(hits.get() + 1);
                    format!("core {core} has served {} hits", hits.get())
                }),
            )
            .route(
                "/echo",
                post(async |req: Request<'_>| {
                    Response::new(StatusCode::OK).body(req.body().to_vec())
                }),
            )
    })
}
