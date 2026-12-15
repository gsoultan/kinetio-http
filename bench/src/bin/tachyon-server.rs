//! The tachyon side of the comparison. Usage: tachyon-server PORT WORKERS

use tachyon::extract::Json;
use tachyon::json::ToJson;
use tachyon::routing::get;
use tachyon::{Request, Router, Server};

#[derive(ToJson)]
struct Message {
    message: &'static str,
    id: u64,
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().and_then(|a| a.parse().ok()).unwrap_or(8080);
    let workers: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(2);
    Server::bind(("127.0.0.1", port))?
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
