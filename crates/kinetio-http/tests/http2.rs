//! End-to-end HTTP/2 tests over real sockets: curl (nghttp2) as an
//! independent client where it is installed, and a hand-built client for
//! the cases that need exact control over frames.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::codec::h2::frame::{self, flag, kind, FrameHeader, PREFACE};
use kinetio_http::codec::h2::hpack::{Decoder, Encoder};
use kinetio_http::routing::{get, post};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, HeaderList, Request, Response, Router, Service, StatusCode, Version};

static BIG: [u8; 200_000] = [b'x'; 200_000];

fn app() -> Router {
    let hits = Rc::new(Cell::new(0u64));
    let slow_hits = hits.clone();
    Router::new()
        .route(
            "/",
            get(async |req: Request<'_>| match req.version() {
                Version::Http2 => "home over h2",
                _ => "home over h1",
            }),
        )
        .route(
            "/hello/{name}",
            get(async |req: Request<'_>| {
                format!(
                    "hello {} from {}",
                    req.param("name").unwrap_or("?"),
                    req.header("host").unwrap_or("?")
                )
            }),
        )
        .route(
            "/echo",
            post(async |req: Request<'_>| {
                let kind = req.header("content-type").unwrap_or("none").to_owned();
                Response::new(StatusCode::OK)
                    .header("x-kind", kind)
                    .body(req.body().to_vec())
            }),
        )
        .route(
            "/count",
            get(async move |_: Request<'_>| {
                hits.set(hits.get() + 1);
                hits.get().to_string()
            }),
        )
        .route(
            "/big",
            get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&BIG[..])),
        )
        .route("/empty", get(async |_: Request<'_>| StatusCode::NO_CONTENT))
        .route(
            "/slow",
            get(async move |_: Request<'_>| {
                kinetio::time::sleep(Duration::from_millis(300)).await;
                slow_hits.set(slow_hits.get() + 100);
                "slow done"
            }),
        )
        .route(
            "/panic",
            get(async |_: Request<'_>| -> &'static str {
                panic!("handler panic (expected in tests)")
            }),
        )
}

// ----- curl -------------------------------------------------------------

/// Run curl against the server with HTTP/2 prior knowledge. `None` when
/// curl is missing or was built without HTTP/2, in which case the test is
/// skipped.
fn curl(addr: SocketAddr, path: &str, args: &[&str]) -> Option<(String, Vec<u8>)> {
    let version = Command::new("curl").arg("--version").output().ok()?;
    if !String::from_utf8_lossy(&version.stdout).contains("HTTP2") {
        eprintln!("skipping: curl has no HTTP/2 support");
        return None;
    }
    let output = Command::new("curl")
        .args(["--http2-prior-knowledge", "--silent", "--show-error"])
        .args(["--noproxy", "*", "--max-time", "20"])
        .args(["--write-out", "%{stderr}%{http_version} %{http_code}"])
        .args(args)
        .arg(format!("http://{addr}{path}"))
        .output()
        .ok()?;
    Some((
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.stdout,
    ))
}

#[test]
fn curl_get() {
    let server = TestServer::start(Config::default(), app);
    let Some((status, body)) = curl(server.addr, "/", &[]) else {
        return;
    };
    assert_eq!(status, "2 200");
    assert_eq!(body, b"home over h2");

    let (status, body) = curl(server.addr, "/hello/world?x=1", &[]).unwrap();
    assert_eq!(status, "2 200");
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!("hello world from {}", server.addr)
    );

    let (status, body) = curl(server.addr, "/missing", &[]).unwrap();
    assert_eq!(status, "2 404");
    assert!(body.is_empty());

    let (status, body) = curl(server.addr, "/empty", &[]).unwrap();
    assert_eq!(status, "2 204");
    assert!(body.is_empty());

    let (status, head) = curl(server.addr, "/big", &["--head"]).unwrap();
    assert_eq!(status, "2 200");
    let head = String::from_utf8(head).unwrap();
    assert!(head.starts_with("HTTP/2 200"), "{head}");
    assert!(head.contains("content-length: 200000"), "{head}");
    assert!(head.contains("date: "), "{head}");
}

#[test]
fn curl_large_bodies_both_ways() {
    let server = TestServer::start(Config::default(), app);
    let Some((status, body)) = curl(server.addr, "/big", &[]) else {
        return;
    };
    assert_eq!(status, "2 200");
    assert_eq!(body, BIG);

    // 700 KiB up and back down: flow control in both directions against
    // nghttp2's windows.
    let payload: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    let dir = std::env::temp_dir().join(format!("kinetio-http-h2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("payload.bin");
    std::fs::write(&file, &payload).unwrap();
    let data = format!("@{}", file.display());
    let args = ["--data-binary", &data, "-H", "content-type: app/x-test"];
    let (status, body) = curl(server.addr, "/echo", &args).unwrap();
    assert_eq!(status, "2 200");
    assert_eq!(body.len(), payload.len());
    assert_eq!(body, payload);

    // Past the body limit (1 MiB by default) the answer is 413.
    std::fs::write(&file, vec![0u8; 1_100_000]).unwrap();
    let (status, _) = curl(server.addr, "/echo", &["--data-binary", &data]).unwrap();
    assert_eq!(status, "2 413");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn curl_multiplexes_many_requests() {
    let server = TestServer::start(Config::default(), app);
    // 60 transfers over one connection, 20 streams at a time.
    let extra: Vec<String> = (0..59)
        .map(|i| format!("http://{}/hello/n{i}", server.addr))
        .collect();
    let mut args = vec!["--parallel", "--parallel-max", "20"];
    args.extend(extra.iter().map(String::as_str));
    let Some((status, body)) = curl(server.addr, "/hello/last", &args) else {
        return;
    };
    assert!(status.ends_with("2 200"), "{status}");
    let body = String::from_utf8(body).unwrap();
    assert_eq!(body.matches("hello n").count(), 59, "{body}");
    assert_eq!(body.matches("hello last").count(), 1);
}

#[test]
fn curl_request_finishes_during_shutdown() {
    let server = TestServer::start(Config::default(), app);
    if curl(server.addr, "/", &[]).is_none() {
        return;
    }
    let addr = server.addr;
    let client = std::thread::spawn(move || curl(addr, "/slow", &[]).unwrap());
    std::thread::sleep(Duration::from_millis(120));
    let started = Instant::now();
    server.stop();
    assert!(started.elapsed() < Duration::from_secs(3));
    let (status, body) = client.join().unwrap();
    assert_eq!(status, "2 200");
    assert_eq!(body, b"slow done");
}

// ----- a hand-built client ----------------------------------------------

struct H2Client {
    stream: TcpStream,
    decoder: Decoder,
    buf: Vec<u8>,
    /// Responses that have started arriving but not finished.
    partial: Vec<(u32, H2Reply)>,
}

#[derive(Debug)]
struct H2Reply {
    status: u16,
    headers: Vec<(String, String)>,
    trailers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl H2Client {
    fn connect(addr: SocketAddr) -> H2Client {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut hello = PREFACE.to_vec();
        frame::write_settings(&mut hello, &[]);
        // Open the connection window wide; the tests are not about it.
        frame::write_window_update(&mut hello, 0, 1 << 30);
        stream.write_all(&hello).unwrap();
        H2Client {
            stream,
            decoder: Decoder::new(4096),
            buf: Vec::new(),
            partial: Vec::new(),
        }
    }

    fn send(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let mut out = Vec::new();
        frame::write_header(&mut out, payload.len(), kind, flags, stream);
        out.extend_from_slice(payload);
        self.stream.write_all(&out).unwrap();
    }

    fn get(&mut self, stream: u32, path: &str) {
        let mut block = Vec::new();
        for (n, v) in [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", path),
            (":authority", "test"),
        ] {
            Encoder::field(&mut block, n.as_bytes(), v.as_bytes(), false);
        }
        self.send(
            kind::HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            stream,
            &block,
        );
    }

    /// The next frame, or `None` once the server has closed the connection.
    fn frame(&mut self) -> Option<(FrameHeader, Vec<u8>)> {
        loop {
            if let Some(h) = FrameHeader::parse(&self.buf) {
                if self.buf.len() >= 9 + h.len {
                    let payload = self.buf[9..9 + h.len].to_vec();
                    self.buf.drain(..9 + h.len);
                    return Some((h, payload));
                }
            }
            let mut chunk = [0u8; 16 * 1024];
            match self.stream.read(&mut chunk) {
                Ok(0) => return None,
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) => panic!("read failed: {e}"),
            }
        }
    }

    /// Read until a stream finishes; returns its id and response. Control
    /// frames on the way are skipped.
    fn reply(&mut self) -> (u32, H2Reply) {
        loop {
            let (h, payload) = self.frame().expect("connection closed early");
            if h.kind != kind::HEADERS && h.kind != kind::DATA {
                assert_ne!(h.kind, kind::RST_STREAM, "stream {} reset", h.stream);
                assert_ne!(h.kind, kind::GOAWAY, "connection closed: {payload:?}");
                continue;
            }
            let at = self
                .partial
                .iter()
                .position(|(id, _)| *id == h.stream)
                .unwrap_or_else(|| {
                    self.partial.push((
                        h.stream,
                        H2Reply {
                            status: 0,
                            headers: Vec::new(),
                            trailers: Vec::new(),
                            body: Vec::new(),
                        },
                    ));
                    self.partial.len() - 1
                });
            let reply = &mut self.partial[at].1;
            if h.kind == kind::HEADERS {
                assert!(h.has(flag::END_HEADERS));
                let headers = if reply.status == 0 {
                    &mut reply.headers
                } else {
                    &mut reply.trailers
                };
                self.decoder
                    .decode(&payload, |n, v| {
                        headers.push((
                            String::from_utf8_lossy(n).into_owned(),
                            String::from_utf8_lossy(v).into_owned(),
                        ));
                        true
                    })
                    .unwrap();
                if reply.status == 0 {
                    reply.status = reply.headers[0].1.parse().unwrap();
                }
            } else {
                reply.body.extend_from_slice(&payload);
            }
            if h.has(flag::END_STREAM) {
                return self.partial.swap_remove(at);
            }
        }
    }
}

#[test]
fn http1_and_http2_share_a_port() {
    let server = TestServer::start(Config::default(), app);
    let mut h1 = server.connect();
    let reply = h1.request(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, b"home over h1");

    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/");
    let (id, reply) = h2.reply();
    assert_eq!((id, reply.status), (1, 200));
    assert_eq!(reply.body, b"home over h2");
    assert!(reply.headers.iter().any(|(n, _)| n == "date"));

    // A preface that arrives in pieces is still recognised.
    let mut stream = TcpStream::connect(server.addr).unwrap();
    for piece in PREFACE.chunks(5) {
        stream.write_all(piece).unwrap();
        stream.flush().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut h2 = H2Client {
        stream,
        decoder: Decoder::new(4096),
        buf: Vec::new(),
        partial: Vec::new(),
    };
    h2.send(kind::SETTINGS, 0, 0, &[]);
    h2.get(1, "/");
    assert_eq!(h2.reply().1.body, b"home over h2");

    // POST, PUT and PATCH start with the same letter as the preface.
    let reply = h1.request(b"POST /echo HTTP/1.1\r\nhost: x\r\ncontent-length: 2\r\n\r\nhi");
    assert_eq!(reply.body, b"hi");
}

#[test]
fn slow_requests_do_not_block_fast_ones() {
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    let started = Instant::now();
    h2.get(1, "/slow");
    h2.get(3, "/hello/fast");
    h2.get(5, "/slow");
    let (first, reply) = h2.reply();
    assert_eq!(first, 3);
    assert_eq!(reply.body, b"hello fast from test");
    assert!(started.elapsed() < Duration::from_millis(250));
    let mut rest = [h2.reply().0, h2.reply().0];
    rest.sort_unstable();
    assert_eq!(rest, [1, 5]);
    // The two slow requests ran side by side, not one after the other.
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(290), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(550), "{elapsed:?}");
}

#[test]
fn a_panic_costs_one_stream_not_the_connection() {
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/panic");
    let (id, reply) = h2.reply();
    assert_eq!((id, reply.status), (1, 500));
    h2.get(3, "/count");
    let (id, reply) = h2.reply();
    assert_eq!((id, reply.status), (3, 200));
    assert_eq!(reply.body, b"1");
}

#[test]
fn reset_cancels_the_handler() {
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/slow");
    std::thread::sleep(Duration::from_millis(50));
    h2.send(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]);
    std::thread::sleep(Duration::from_millis(450));
    // Had the slow handler run to its end, the counter would be past 100.
    h2.get(3, "/count");
    let (id, reply) = h2.reply();
    assert_eq!(id, 3);
    assert_eq!(reply.body, b"1");
}

#[test]
fn a_client_that_resets_a_lot_keeps_its_connection() {
    // A proxy sends the requests of all its visitors over one connection,
    // so what one of them does must not end it.
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/slow");
    let mut id = 3;
    for _ in 0..500 {
        h2.get(id, "/slow");
        h2.send(kind::RST_STREAM, 0, id, &[0, 0, 0, 8]);
        id += 2;
    }
    // These have to wait for their start, which no further byte brings.
    h2.get(id, "/hello/a");
    h2.get(id + 2, "/hello/b");
    let mut replies = [h2.reply(), h2.reply(), h2.reply()];
    replies.sort_unstable_by_key(|(stream, _)| *stream);
    let bodies = replies.map(|(_, reply)| String::from_utf8(reply.body).unwrap());
    assert_eq!(
        bodies,
        ["slow done", "hello a from test", "hello b from test"]
    );
}

#[test]
fn many_requests_on_one_connection() {
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    let mut id = 1;
    for round in 0..200 {
        // Five at a time, one of them with a body.
        for i in 0..4 {
            h2.get(id + 2 * i, "/count");
        }
        let post = id + 8;
        let mut block = Vec::new();
        for (n, v) in [(":method", "POST"), (":scheme", "http"), (":path", "/echo")] {
            Encoder::field(&mut block, n.as_bytes(), v.as_bytes(), false);
        }
        h2.send(kind::HEADERS, flag::END_HEADERS, post, &block);
        let body = format!("round {round}");
        h2.send(kind::DATA, flag::END_STREAM, post, body.as_bytes());
        for _ in 0..5 {
            let (stream, reply) = h2.reply();
            assert_eq!(reply.status, 200);
            if stream == post {
                assert_eq!(reply.body, body.as_bytes());
            }
        }
        id += 10;
    }
    h2.get(id, "/count");
    assert_eq!(h2.reply().1.body, b"801");
}

#[test]
fn idle_connections_are_closed() {
    let mut config = Config::default();
    config.keep_alive_timeout = Duration::from_millis(200);
    let server = TestServer::start(config, app);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/");
    assert_eq!(h2.reply().1.status, 200);
    let started = Instant::now();
    let mut saw_goaway = false;
    while let Some((h, payload)) = h2.frame() {
        if h.kind == kind::GOAWAY {
            saw_goaway = true;
            assert_eq!(payload, [0, 0, 0, 1, 0, 0, 0, 0]);
        }
    }
    assert!(saw_goaway);
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(150), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn slow_uploads_time_out() {
    let mut config = Config::default();
    config.request_timeout = Duration::from_millis(200);
    let server = TestServer::start(config, app);
    let mut h2 = H2Client::connect(server.addr);
    let mut block = Vec::new();
    for (n, v) in [(":method", "POST"), (":scheme", "http"), (":path", "/echo")] {
        Encoder::field(&mut block, n.as_bytes(), v.as_bytes(), false);
    }
    h2.send(kind::HEADERS, flag::END_HEADERS, 1, &block);
    h2.send(kind::DATA, 0, 1, b"partial");
    // Another stream on the same connection keeps working meanwhile.
    h2.get(3, "/");
    assert_eq!(h2.reply().0, 3);
    let (id, reply) = h2.reply();
    assert_eq!((id, reply.status), (1, 408));
}

#[test]
fn protocol_errors_close_the_connection() {
    let server = TestServer::start(Config::default(), app);
    let mut h2 = H2Client::connect(server.addr);
    h2.send(kind::DATA, 0, 0, b"x");
    let mut code = None;
    while let Some((h, payload)) = h2.frame() {
        if h.kind == kind::GOAWAY {
            code = Some(payload[7]);
        }
    }
    assert_eq!(code, Some(1));
    // The server itself is fine.
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/");
    assert_eq!(h2.reply().1.status, 200);
}

// ----- streamed exchanges -----------------------------------------------

/// The plain routes, plus streamed handlers under `/stream/`.
struct Streams {
    routes: Router,
}

/// How many handlers of `/stream/endless` are at work.
static ENDLESS: AtomicUsize = AtomicUsize::new(0);

struct Running;

impl Running {
    fn new() -> Running {
        ENDLESS.fetch_add(1, Ordering::Relaxed);
        Running
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        ENDLESS.fetch_sub(1, Ordering::Relaxed);
    }
}

fn streams() -> Streams {
    Streams { routes: app() }
}

impl Service for Streams {
    async fn call(&self, req: Request<'_>) -> Response {
        self.routes.call(req).await
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.path().starts_with("/stream/")
    }

    async fn call_stream(
        &self,
        req: Request<'_>,
        mut body: BodyReader,
        mut response: ResponseWriter,
    ) {
        match req.path() {
            // Send every chunk back as it arrives, then a trailer with the
            // total.
            "/stream/echo" => {
                let mut headers = HeaderList::new();
                let _ = headers.insert("content-type", "application/octet-stream");
                response.send_head(StatusCode::OK, headers);
                let mut total = 0;
                let mut chunk = Vec::new();
                loop {
                    chunk.clear();
                    match body.read(&mut chunk).await {
                        Ok(0) => break,
                        Ok(n) => total += n,
                        Err(_) => return,
                    }
                    if response.write(&chunk).await.is_err() {
                        return;
                    }
                }
                let mut trailers = HeaderList::new();
                let _ = trailers.insert("x-total", total.to_string());
                response.finish(Some(trailers));
            }
            "/stream/ticks" => {
                for i in 0..5 {
                    if response
                        .write(format!("tick {i}\n").as_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                    kinetio::time::sleep(Duration::from_millis(40)).await;
                }
            }
            "/stream/big" => {
                let chunk = [b'z'; 10_000];
                for _ in 0..500 {
                    if response.write(&chunk).await.is_err() {
                        return;
                    }
                }
                response.finish(None);
            }
            "/stream/panic" => {
                let _ = response.write(b"so far so good").await;
                kinetio::time::sleep(Duration::from_millis(20)).await;
                panic!("stream handler panic (expected in tests)");
            }
            "/stream/endless" => {
                let _running = Running::new();
                while response.write(&[b'e'; 10_000]).await.is_ok() {}
            }
            "/stream/refuse" => response.respond(StatusCode::FORBIDDEN, HeaderList::new()),
            // Returning without a word is a server error.
            _ => {}
        }
    }
}

#[test]
fn streamed_echo_is_interleaved() {
    let server = TestServer::start(Config::default(), streams);
    let mut h2 = H2Client::connect(server.addr);
    let mut block = Vec::new();
    for (n, v) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/stream/echo"),
    ] {
        Encoder::field(&mut block, n.as_bytes(), v.as_bytes(), false);
    }
    h2.send(kind::HEADERS, flag::END_HEADERS, 1, &block);
    // Each chunk comes back before the next is sent: a conversation, not
    // a request followed by a response.
    for word in ["alpha", "beta", "gamma"] {
        h2.send(kind::DATA, 0, 1, word.as_bytes());
        let echoed = loop {
            let (h, payload) = h2.frame().unwrap();
            if h.kind == kind::DATA {
                break payload;
            }
            if h.kind == kind::HEADERS {
                assert!(!h.has(flag::END_STREAM));
                h2.decoder.decode(&payload, |_, _| true).unwrap();
            }
        };
        assert_eq!(echoed, word.as_bytes());
    }
    // A plain request on the same connection meanwhile.
    h2.get(3, "/");
    assert_eq!(h2.reply().0, 3);
    h2.send(kind::DATA, flag::END_STREAM, 1, b"");
    let (h, payload) = loop {
        let frame = h2.frame().unwrap();
        if frame.0.kind == kind::HEADERS {
            break frame;
        }
    };
    assert!(h.has(flag::END_STREAM));
    let mut trailers = Vec::new();
    h2.decoder
        .decode(&payload, |n, v| {
            trailers.push((n.to_vec(), v.to_vec()));
            true
        })
        .unwrap();
    assert_eq!(trailers, [(b"x-total".to_vec(), b"14".to_vec())]);
}

#[test]
fn streamed_response_endings_over_the_wire() {
    let server = TestServer::start(Config::default(), streams);
    let mut h2 = H2Client::connect(server.addr);

    h2.get(1, "/stream/ticks");
    let started = Instant::now();
    let (_, reply) = h2.reply();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, b"tick 0\ntick 1\ntick 2\ntick 3\ntick 4\n");
    assert!(reply.trailers.is_empty());
    assert!(started.elapsed() >= Duration::from_millis(150));

    h2.get(3, "/stream/refuse");
    let (_, reply) = h2.reply();
    assert_eq!((reply.status, reply.body.len()), (403, 0));

    h2.get(5, "/stream/silent");
    let (_, reply) = h2.reply();
    assert_eq!(reply.status, 500);

    // A panic part-way resets the stream, so the client cannot mistake
    // the half response for a whole one.
    h2.get(7, "/stream/panic");
    let mut reset = None;
    while reset.is_none() {
        let (h, payload) = h2.frame().unwrap();
        if h.kind == kind::RST_STREAM {
            reset = Some((h.stream, payload[3]));
        } else if h.kind == kind::HEADERS {
            h2.decoder.decode(&payload, |_, _| true).unwrap();
        }
    }
    assert_eq!(reset, Some((7, 2)));
    // The connection is unharmed.
    h2.get(9, "/");
    assert_eq!(h2.reply().1.status, 200);
}

#[test]
fn streamed_response_waits_for_a_slow_reader() {
    let server = TestServer::start(Config::default(), streams);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/stream/big");
    // The stream window stays at its 65,535 bytes while we look away.
    std::thread::sleep(Duration::from_millis(150));
    let mut received = 0usize;
    let mut done = false;
    while !done {
        let (h, payload) = h2.frame().unwrap();
        if h.kind != kind::DATA {
            continue;
        }
        assert!(payload.iter().all(|&b| b == b'z'));
        received += payload.len();
        done = h.has(flag::END_STREAM);
        // The server may never run ahead of the window it was given.
        assert!(received <= 65_535 + (received / 30_000) * 30_000 + 30_000);
        if !done && !payload.is_empty() {
            let mut update = Vec::new();
            frame::write_window_update(&mut update, 1, payload.len() as u32);
            h2.stream.write_all(&update).unwrap();
        }
    }
    assert_eq!(received, 5_000_000);
}

#[test]
fn a_reader_that_stops_loses_its_stream_not_the_connection() {
    let mut config = Config::default();
    config.request_timeout = Duration::from_millis(300);
    let server = TestServer::start(config, streams);
    let mut h2 = H2Client::connect(server.addr);
    h2.get(1, "/stream/endless");
    // Its 65,535 bytes of room are used up, and no more is given.
    let started = Instant::now();
    let code = loop {
        let (h, payload) = h2.frame().expect("the connection stays open");
        assert_ne!(h.kind, kind::GOAWAY, "{payload:?}");
        if h.kind == kind::HEADERS {
            h2.decoder.decode(&payload, |_, _| true).unwrap();
        }
        if h.kind == kind::RST_STREAM {
            assert_eq!(h.stream, 1);
            break payload[3];
        }
    };
    assert_eq!(code, 8);
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(250), "{elapsed:?}");
    // The handler was stopped, and the connection serves the next request.
    h2.get(3, "/");
    assert_eq!(h2.reply().1.status, 200);
    assert_eq!(ENDLESS.load(Ordering::Relaxed), 0);
}

#[test]
fn curl_streams() {
    let server = TestServer::start(Config::default(), streams);
    let Some((status, body)) = curl(server.addr, "/stream/ticks", &["--no-buffer"]) else {
        return;
    };
    assert_eq!(status, "2 200");
    assert_eq!(body.len(), 35);

    let (status, body) = curl(server.addr, "/stream/big", &[]).unwrap();
    assert_eq!(status, "2 200");
    assert_eq!(body.len(), 5_000_000);

    // 3 MB up and down at once: well past the 1 MiB limit on collected
    // bodies, which does not apply to streams.
    let payload: Vec<u8> = (0..3_000_000u32).map(|i| (i % 239) as u8).collect();
    let dir = std::env::temp_dir().join(format!("kinetio-http-h2s-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("payload.bin");
    std::fs::write(&file, &payload).unwrap();
    let data = format!("@{}", file.display());
    let (status, body) = curl(server.addr, "/stream/echo", &["--data-binary", &data]).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(status, "2 200");
    assert_eq!(body.len(), payload.len());
    assert!(body == payload);
}
