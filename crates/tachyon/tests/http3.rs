//! HTTP/3 end to end: quic-go's HTTP/3 client against a tachyon server
//! over UDP. Skipped where Go is not installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::path::Path;
use std::process::Command;

use common::{fixture, TestServer};
use tachyon::routing::{get, post};
use tachyon::stream::{BodyReader, ResponseWriter};
use tachyon::{Config, HeaderList, Request, Response, Router, Service, StatusCode, Version};

static BIG: [u8; 3_000_000] = [b'x'; 3_000_000];

fn router() -> Router {
    Router::new()
        .route(
            "/",
            get(async |req: Request<'_>| {
                assert_eq!(req.version(), Version::Http3);
                Response::text("hello over h3").header("X-Custom", "a value")
            }),
        )
        .route(
            "/users/{id}",
            get(async |req: Request<'_>| {
                format!(
                    "user {} verbose={} token={} cookie={} host={}",
                    req.param("id").unwrap_or("?"),
                    req.query_param("verbose").unwrap_or_default(),
                    req.header("x-token").unwrap_or("-"),
                    req.header("cookie").unwrap_or("-"),
                    req.header("host").unwrap_or("-"),
                )
            }),
        )
        .route(
            "/big",
            get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&BIG[..])),
        )
        .route(
            "/echo",
            post(async |req: Request<'_>| Response::new(StatusCode::OK).body(req.body().to_vec())),
        )
        .route(
            "/panic",
            get(async |_: Request<'_>| -> &'static str { panic!("on purpose") }),
        )
}

/// The router, plus one path handled as a stream.
struct App(Router);

impl Service for App {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        self.0.call(req)
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.path() == "/stream"
    }

    async fn call_stream(
        &self,
        _: Request<'_>,
        mut body: BodyReader,
        mut response: ResponseWriter,
    ) {
        response.send_head(StatusCode::OK, HeaderList::new());
        let mut total = 0;
        let mut chunk = Vec::new();
        loop {
            chunk.clear();
            match body.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
            chunk.make_ascii_uppercase();
            if response.write(&chunk).await.is_err() {
                return;
            }
        }
        let mut trailers = HeaderList::new();
        trailers.insert("x-total", total.to_string()).unwrap();
        response.finish(Some(trailers));
    }
}

#[test]
fn quic_go_http3_client() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/h3-go");
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("h3-go");
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&client)
        .arg(".")
        .current_dir(&source)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );

    let server = TestServer::start_h3(Config::default(), || App(router()));
    let run = Command::new(&client)
        .arg(format!("localhost:{}", server.addr.port()))
        .arg(fixture("cert.pem"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    server.stop();
}
