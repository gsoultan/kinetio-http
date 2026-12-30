//! Clients that are slow, stuck or hostile must not hold a connection,
//! a core or each other up.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::Read;
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::routing::{get, post, stream};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, Method, Request, Response, Router, StatusCode};

/// More than the kernel buffers for one loopback connection.
const HUGE: usize = 32 * 1024 * 1024;

static HUGE_BODY: [u8; HUGE] = [b'x'; HUGE];

fn server() -> TestServer {
    let mut config = Config::default();
    config.request_timeout = Duration::from_millis(400);
    config.max_body_size = 4 * 1024 * 1024;
    TestServer::start(config, || {
        Router::new()
            .route("/", get(async |_: Request<'_>| "home"))
            .route(
                "/static",
                get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&HUGE_BODY[..])),
            )
            .route("/owned", get(async |_: Request<'_>| vec![b'x'; HUGE]))
            .route("/stream", stream(Method::Get, huge_at_once))
            .route("/lent", stream(Method::Get, huge_and_lent))
            .route(
                "/slow",
                get(async |_: Request<'_>| {
                    kinetio::time::sleep(Duration::from_millis(1500)).await;
                    "slow"
                }),
            )
            .route(
                "/length",
                post(async |req: Request<'_>| req.body().len().to_string()),
            )
    })
}

/// A streamed response whose handler has all of it at once.
async fn huge_at_once(_: Request<'_>, _: BodyReader, mut response: ResponseWriter) {
    let _ = response.write_vec(&mut vec![b'x'; HUGE]).await;
}

/// The same, with a buffer that it wants back.
async fn huge_and_lent(_: Request<'_>, _: BodyReader, mut response: ResponseWriter) {
    let _ = response.lend(&mut vec![b'x'; HUGE]).await;
}

fn get_req(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").into_bytes()
}

/// Read until the server closes, pausing for `pause` after each piece.
fn drain(stream: &mut std::net::TcpStream, stop_at: usize, pause: Duration) -> usize {
    let mut piece = vec![0; 256 * 1024];
    let mut total = 0;
    while total < stop_at {
        match stream.read(&mut piece) {
            Ok(n) if n > 0 => total += n,
            _ => break,
        }
        std::thread::sleep(pause);
    }
    total
}

#[test]
fn a_client_that_stops_reading_is_disconnected() {
    let server = server();
    for path in ["/static", "/owned", "/stream", "/lent"] {
        let mut client = server.connect();
        client.send(&get_req(path));
        std::thread::sleep(Duration::from_millis(1500));
        let got = drain(&mut client.stream, HUGE, Duration::ZERO);
        assert!(got < HUGE, "{path}: the server kept the connection");
    }
}

#[test]
fn a_client_that_reads_slowly_gets_everything() {
    let server = server();
    for path in ["/static", "/owned", "/stream", "/lent"] {
        let mut client = server.connect();
        client.send(&get_req(path));
        let started = Instant::now();
        let got = drain(&mut client.stream, HUGE, Duration::from_millis(8));
        assert!(got >= HUGE, "{path}: only {got} bytes arrived");
        assert!(started.elapsed() > Duration::from_millis(800));
    }
}

#[test]
fn a_slow_handler_does_not_hold_back_earlier_responses() {
    let server = server();
    let mut client = server.connect();
    client.send(&[get_req("/"), get_req("/slow"), get_req("/")].concat());
    let started = Instant::now();
    assert_eq!(client.read_reply(false).text(), "home");
    assert!(started.elapsed() < Duration::from_millis(1000));
    assert_eq!(client.read_reply(false).text(), "slow");
    assert_eq!(client.read_reply(false).text(), "home");
}

/// A body in one-byte chunks, arriving in small pieces, used to be decoded
/// again from its start for each piece.
#[test]
fn tiny_chunks_do_not_burn_cpu() {
    const CHUNKS: usize = 1_000_000;
    let mut config = Config::default();
    config.max_body_size = 4 * 1024 * 1024;
    let server = TestServer::start(config, || {
        Router::new().route(
            "/length",
            post(async |req: Request<'_>| req.body().len().to_string()),
        )
    });
    let mut client = server.connect();
    client.send(b"POST /length HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n");
    let started = Instant::now();
    let piece = b"1\r\nx\r\n".repeat(200);
    for _ in 0..CHUNKS / 200 {
        client.send(&piece);
    }
    client.send(b"0\r\n\r\n");
    assert_eq!(client.read_reply(false).text(), CHUNKS.to_string());
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "took {took:?}");
}

/// The same for a head that arrives a byte at a time.
#[test]
fn a_head_in_single_bytes_is_accepted() {
    let server = TestServer::start(Config::default(), || {
        Router::new().route("/", get(async |_: Request<'_>| "home"))
    });
    let mut client = server.connect();
    for byte in b"GET / HTTP/1.1\r\nHost: t\r\nX-One: 1\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n" {
        client.send(&[*byte]);
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(client.read_reply(false).text(), "home");
    assert_eq!(client.read_reply(false).text(), "home");
}
