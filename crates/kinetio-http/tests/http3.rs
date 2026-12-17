//! HTTP/3 end to end: quic-go's HTTP/3 client against a kinetio-http server
//! over UDP. Skipped where Go is not installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fixture, TestServer};
use kinetio_http::routing::{get, post};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{
    Config, HeaderList, Request, Response, Router, Server, Service, Shutdown, StatusCode, Version,
};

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

/// Build the Go client, or say why not.
fn go_client() -> Option<PathBuf> {
    static BUILD: Mutex<()> = Mutex::new(());
    let _one_at_a_time = BUILD.lock().unwrap();
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return None;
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
    Some(client)
}

/// Run the Go client's whole exchange against `port`.
fn exchange(client: &Path, port: u16) {
    let run = Command::new(client)
        .arg(format!("localhost:{port}"))
        .arg(fixture("cert.pem"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn quic_go_http3_client() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start_h3(Config::default(), || App(router()));
    exchange(&client, server.addr.port());
    server.stop();
}

/// The whole server: HTTP/3 on the UDP port beside HTTP/1.1 and HTTP/2
/// on the TCP port of the same number, on two cores.
#[test]
fn server_with_http3_beside_tcp() {
    let Some(client) = go_client() else {
        return;
    };
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    let tls = kinetio_http::tls::ServerConfig::from_pem(&certificate, &key)
        .unwrap()
        .alpn(&[b"h2", b"http/1.1"])
        .unwrap();
    let shutdown = Shutdown::new();
    let handle = shutdown.clone();
    let thread = std::thread::spawn(move || {
        Server::bind(addr)
            .unwrap()
            .workers(2)
            .with_tls(Arc::new(tls))
            .with_http3()
            .with_shutdown(handle)
            .serve(|_| App(router()))
    });

    // Over TCP, once the listeners are up.
    let url = format!("https://localhost:{port}/users/7");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let curl = Command::new("curl")
            .args(["-sS", "--http2", "--cacert"])
            .arg(fixture("cert.pem"))
            .arg(&url)
            .output();
        match curl {
            Err(_) => {
                eprintln!("curl is not installed; the TCP side goes unchecked");
                std::thread::sleep(Duration::from_millis(300));
                break;
            }
            Ok(curl) if curl.status.success() => {
                let body = String::from_utf8_lossy(&curl.stdout);
                assert!(body.starts_with("user 7 "), "{body}");
                break;
            }
            Ok(curl) => {
                assert!(
                    Instant::now() < deadline,
                    "{}",
                    String::from_utf8_lossy(&curl.stderr)
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
    // Over QUIC.
    exchange(&client, port);

    shutdown.shutdown();
    thread.join().unwrap().unwrap();
}

#[test]
fn http3_without_a_certificate_is_refused() {
    let error = Server::bind("127.0.0.1:0")
        .unwrap()
        .with_http3()
        .serve(|_| App(router()))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}
