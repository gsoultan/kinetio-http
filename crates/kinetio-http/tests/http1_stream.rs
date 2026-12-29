//! Streamed exchanges over HTTP/1.1: request bodies read as they arrive
//! and responses written as chunks, over real sockets, with a hand-built
//! client and with curl where it is installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown as Half, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::routing::{get, stream};
use kinetio_http::sse::{Event, Sse};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, HeaderList, Method, Request, Response, Router, Service, StatusCode};

/// Set when a handler is dropped before it finished.
static CANCELLED: AtomicBool = AtomicBool::new(false);

struct OnDrop;

impl Drop for OnDrop {
    fn drop(&mut self) {
        CANCELLED.store(true, Ordering::SeqCst);
    }
}

struct App(Router);

fn app() -> App {
    App(Router::new().route("/plain", get(async |_: Request<'_>| "plain")))
}

impl Service for App {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        self.0.call(req)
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
            // Every piece comes back upper-cased as it arrives, then a
            // trailer with the total.
            "/stream/echo" => {
                let mut headers = HeaderList::new();
                headers.insert("x-mode", "echo").unwrap();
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
                    chunk.make_ascii_uppercase();
                    if response.write(&chunk).await.is_err() {
                        return;
                    }
                }
                let mut trailers = HeaderList::new();
                trailers.insert("x-total", total.to_string()).unwrap();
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
                    kinetio::time::sleep(Duration::from_millis(60)).await;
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
            "/stream/forever" => {
                let guard = OnDrop;
                loop {
                    if response.write(&[b'.'; 1024]).await.is_err() {
                        break;
                    }
                    kinetio::time::sleep(Duration::from_millis(5)).await;
                }
                // Reached only if the write fails first; either way the
                // handler has noticed.
                drop(guard);
            }
            "/stream/panic-early" => panic!("stream handler panic (expected in tests)"),
            "/stream/panic-late" => {
                let _ = response.write(b"so far so good").await;
                kinetio::time::sleep(Duration::from_millis(20)).await;
                panic!("stream handler panic (expected in tests)");
            }
            "/stream/refuse" => response.respond(StatusCode::FORBIDDEN, HeaderList::new()),
            "/stream/no-content" => {
                response.send_head(StatusCode::NO_CONTENT, HeaderList::new());
                response.finish(None);
            }
            // Returning without a word is a server error.
            _ => {}
        }
    }
}

/// One response as it came off the wire.
#[derive(Debug)]
struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
    /// Sizes of the chunks the body arrived in, if it was chunked.
    chunks: Vec<usize>,
    trailers: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

struct Client {
    stream: TcpStream,
    pending: Vec<u8>,
}

impl Client {
    fn connect(server: &TestServer) -> Client {
        let stream = TcpStream::connect(server.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        Client {
            stream,
            pending: Vec::new(),
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    fn fill(&mut self) -> usize {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.stream.read(&mut chunk).unwrap_or(0);
        self.pending.extend_from_slice(&chunk[..n]);
        n
    }

    /// Wait for `pattern`; returns the offset just past it.
    fn until(&mut self, from: usize, pattern: &[u8]) -> Option<usize> {
        loop {
            let found = self.pending[from..]
                .windows(pattern.len())
                .position(|w| w == pattern);
            if let Some(p) = found {
                return Some(from + p + pattern.len());
            }
            if self.fill() == 0 {
                return None;
            }
        }
    }

    fn have(&mut self, len: usize) -> bool {
        while self.pending.len() < len {
            if self.fill() == 0 {
                return false;
            }
        }
        true
    }

    fn head(&mut self) -> Reply {
        let end = self
            .until(0, b"\r\n\r\n")
            .expect("closed before a response head");
        let head = String::from_utf8(self.pending.drain(..end).collect()).unwrap();
        Reply {
            status: head[9..12].parse().unwrap(),
            head,
            body: Vec::new(),
            chunks: Vec::new(),
            trailers: String::new(),
        }
    }

    /// Read the next chunk of a chunked body; `None` at its end, after
    /// the trailers have been read into `reply`.
    fn chunk(&mut self, reply: &mut Reply) -> Option<Vec<u8>> {
        let line = self
            .until(0, b"\r\n")
            .expect("closed inside a chunked body");
        let size =
            usize::from_str_radix(std::str::from_utf8(&self.pending[..line - 2]).unwrap(), 16)
                .unwrap();
        self.pending.drain(..line);
        if size == 0 {
            // Trailer lines, then an empty one.
            loop {
                let end = self.until(0, b"\r\n").expect("closed inside trailers");
                let line: Vec<u8> = self.pending.drain(..end).collect();
                if line == b"\r\n" {
                    return None;
                }
                reply.trailers.push_str(std::str::from_utf8(&line).unwrap());
            }
        }
        assert!(self.have(size + 2), "closed inside a chunk");
        let data: Vec<u8> = self.pending.drain(..size).collect();
        assert_eq!(self.pending.drain(..2).as_slice(), b"\r\n");
        reply.chunks.push(size);
        reply.body.extend_from_slice(&data);
        Some(data)
    }

    /// Read a whole response, whatever its framing.
    fn reply(&mut self) -> Reply {
        let mut reply = self.head();
        if reply.header("transfer-encoding") == Some("chunked") {
            while self.chunk(&mut reply).is_some() {}
        } else if let Some(length) = reply.header("content-length") {
            let length: usize = length.parse().unwrap();
            assert!(self.have(length), "closed inside a response body");
            reply.body = self.pending.drain(..length).collect();
        } else if reply.header("connection") == Some("close") {
            while self.fill() > 0 {}
            reply.body = std::mem::take(&mut self.pending);
        }
        reply
    }

    fn is_closed(&mut self) -> bool {
        self.pending.is_empty() && self.fill() == 0
    }
}

fn server() -> TestServer {
    TestServer::start(Config::default(), app)
}

#[test]
fn echo_is_a_conversation() {
    let server = server();
    let mut client = Client::connect(&server);
    client.send(b"POST /stream/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n");
    let mut reply = client.head();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("transfer-encoding"), Some("chunked"));
    assert_eq!(reply.header("x-mode"), Some("echo"));
    assert_eq!(reply.header("content-length"), None);
    // Each piece comes back before the next is sent.
    for word in ["hello", "streamed", "world"] {
        client.send(format!("{:x}\r\n{word}\r\n", word.len()).as_bytes());
        let back = client.chunk(&mut reply).unwrap();
        assert_eq!(back, word.to_ascii_uppercase().as_bytes());
    }
    client.send(b"0\r\nX-Ignored: yes\r\n\r\n");
    assert!(client.chunk(&mut reply).is_none());
    assert_eq!(reply.trailers, "x-total: 18\r\n");

    // The connection goes on to serve ordinary and streamed requests.
    client.send(b"GET /plain HTTP/1.1\r\nHost: x\r\n\r\n");
    let plain = client.reply();
    assert_eq!((plain.status, &plain.body[..]), (200, &b"plain"[..]));
    client.send(b"POST /stream/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nagain");
    let again = client.reply();
    assert_eq!(again.body, b"AGAIN");
    assert_eq!(again.trailers, "x-total: 5\r\n");
    server.stop();
}

#[test]
fn chunks_split_anywhere_decode_the_same() {
    let server = server();
    let wire = b"POST /stream/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n\
        4\r\nwiki\r\n5;ext=1\r\npedia\r\nb\r\n in chunks.\r\n0\r\n\r\n\
        GET /plain HTTP/1.1\r\nHost: x\r\n\r\n";
    for step in [1, 2, 3, 7, 64, wire.len()] {
        let mut client = Client::connect(&server);
        for piece in wire.chunks(step) {
            client.send(piece);
            if step < 64 {
                std::thread::sleep(Duration::from_micros(300));
            }
        }
        let reply = client.reply();
        assert_eq!(reply.body, b"WIKIPEDIA IN CHUNKS.", "step {step}");
        assert_eq!(reply.trailers, "x-total: 20\r\n");
        // The request that followed in the same bytes is not lost.
        assert_eq!(client.reply().body, b"plain", "step {step}");
    }
    server.stop();
}

#[test]
fn ticks_arrive_as_they_are_written() {
    let server = server();
    let mut client = Client::connect(&server);
    let start = Instant::now();
    client.send(b"GET /stream/ticks HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut reply = client.head();
    let first = client.chunk(&mut reply).unwrap();
    let first_at = start.elapsed();
    assert_eq!(first, b"tick 0\n");
    while client.chunk(&mut reply).is_some() {}
    let total = start.elapsed();
    assert_eq!(reply.body, b"tick 0\ntick 1\ntick 2\ntick 3\ntick 4\n");
    assert_eq!(reply.chunks, [7; 5]);
    assert!(
        first_at < Duration::from_millis(150) && total >= Duration::from_millis(240),
        "first after {first_at:?}, all after {total:?}"
    );
    server.stop();
}

#[test]
fn large_bodies_in_both_directions() {
    let server = server();
    // Down: five megabytes that the handler writes faster than they go.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/big HTTP/1.1\r\nHost: x\r\n\r\n");
    let reply = client.reply();
    assert_eq!(reply.body.len(), 5_000_000);
    assert!(reply.body.iter().all(|&b| b == b'z'));

    // Up and down at once, far more than any window: the client writes
    // from another thread while this one reads.
    let mut client = Client::connect(&server);
    let body: Vec<u8> = (0..4_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    client.send(
        format!(
            "POST /stream/echo HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    let mut upload = client.stream.try_clone().unwrap();
    let sent = body.clone();
    let writer = std::thread::spawn(move || upload.write_all(&sent).unwrap());
    let reply = client.reply();
    writer.join().unwrap();
    assert_eq!(reply.body, body.to_ascii_uppercase());
    assert_eq!(reply.trailers, "x-total: 4000000\r\n");
    server.stop();
}

#[test]
fn http10_and_head() {
    let server = server();
    // HTTP/1.0 knows no chunks: the body runs to the end of the connection.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/ticks HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    let reply = client.reply();
    assert_eq!(reply.header("transfer-encoding"), None);
    assert_eq!(reply.header("connection"), Some("close"));
    assert_eq!(reply.body, b"tick 0\ntick 1\ntick 2\ntick 3\ntick 4\n");
    assert!(client.is_closed());

    // HEAD gets the head alone, and the connection stays usable.
    let mut client = Client::connect(&server);
    client.send(
        b"HEAD /stream/ticks HTTP/1.1\r\nHost: x\r\n\r\nGET /plain HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let head = client.head();
    assert_eq!(head.status, 200);
    assert_eq!(client.reply().body, b"plain");

    // So does a status that never has a body.
    client.send(
        b"GET /stream/no-content HTTP/1.1\r\nHost: x\r\n\r\nGET /plain HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let head = client.head();
    assert_eq!(head.status, 204);
    assert_eq!(head.header("transfer-encoding"), None);
    assert_eq!(client.reply().body, b"plain");
    server.stop();
}

#[test]
fn refusals_and_failures() {
    let server = server();
    // A handler may answer with a head alone.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/refuse HTTP/1.1\r\nHost: x\r\n\r\n");
    let reply = client.reply();
    assert_eq!(
        (reply.status, reply.header("content-length")),
        (403, Some("0"))
    );
    client.send(b"GET /plain HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(client.reply().body, b"plain");

    // Answering without reading the body costs the connection when the
    // rest of it does not follow, since it cannot be told from a request.
    let mut client = Client::connect(&server);
    client.send(b"POST /stream/refuse HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n12345");
    assert_eq!(client.reply().status, 403);
    assert!(client.is_closed());

    // Saying nothing at all is a server error.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/silent HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(client.reply().status, 500);

    // A panic before the response starts is a 500 on a closed connection.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/panic-early HTTP/1.1\r\nHost: x\r\n\r\n");
    let reply = client.reply();
    assert_eq!(
        (reply.status, reply.header("connection")),
        (500, Some("close"))
    );
    assert!(client.is_closed());

    // A panic after it has started cuts the body short: no last chunk.
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/panic-late HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut reply = client.head();
    assert_eq!(client.chunk(&mut reply).unwrap(), b"so far so good");
    assert!(client.is_closed());

    // Broken chunk framing ends the connection.
    let mut client = Client::connect(&server);
    client
        .send(b"POST /stream/echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n");
    let _ = client.head();
    assert!(client.is_closed());

    // And the server is still serving.
    let mut client = Client::connect(&server);
    client.send(b"GET /plain HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(client.reply().body, b"plain");
    server.stop();
}

/// A response sent before the request body has ended reaches the client
/// whole, and the connection carries on, whether the end was only late or
/// a real part of the body was never read.
#[test]
fn a_response_that_overtakes_the_request_body() {
    let server = server();
    let late = Duration::from_millis(50);
    let mut client = Client::connect(&server);
    for (framing, rest) in [
        ("Transfer-Encoding: chunked", b"0\r\n\r\n".to_vec()),
        (
            "Transfer-Encoding: chunked",
            [b"9c40\r\n", &[b'x'; 40_000][..], b"\r\n0\r\n\r\n"].concat(),
        ),
        ("Content-Length: 100003", vec![b'x'; 100_000]),
    ] {
        let start: &[u8] = if framing.starts_with("T") {
            b"3\r\nabc\r\n"
        } else {
            b"abc"
        };
        client.send(
            format!("POST /stream/refuse HTTP/1.1\r\nHost: x\r\n{framing}\r\n\r\n").as_bytes(),
        );
        client.send(start);
        // The response is on its way before the body is finished.
        std::thread::sleep(late);
        client.send(&rest);
        std::thread::sleep(late);
        assert_eq!(client.reply().status, 403, "{framing}");
    }
    server.stop();
}

/// A client that sends all of a large body before it reads anything still
/// gets the answer that refused it, not a reset connection.
#[test]
fn a_refusal_reaches_a_client_still_sending() {
    let server = server();
    let body = vec![b'x'; 8 << 20];
    // One refused by its handler, and one the server won't hold in memory.
    for (path, status) in [("/stream/refuse", 403), ("/plain", 413)] {
        for framing in ["Content-Length: 8388608", "Transfer-Encoding: chunked"] {
            let mut client = Client::connect(&server);
            client.send(format!("POST {path} HTTP/1.1\r\nHost: x\r\n{framing}\r\n\r\n").as_bytes());
            if framing.starts_with('T') {
                client.send(b"800000\r\n");
            }
            client.send(&body);
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(client.reply().status, status, "{path} {framing}");
            assert!(client.is_closed());
        }
    }
    server.stop();
}

/// A body too large to throw away, or one that never ends, closes the
/// connection instead of holding it.
#[test]
fn an_unread_body_is_not_waited_for_forever() {
    let server = server();
    for length in [10, 100_000_000] {
        let mut client = Client::connect(&server);
        client.send(
            format!(
                "POST /stream/refuse HTTP/1.1\r\nHost: x\r\nContent-Length: {length}\r\n\r\nabc"
            )
            .as_bytes(),
        );
        let started = Instant::now();
        assert_eq!(client.reply().status, 403);
        assert!(client.is_closed());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    server.stop();
}

#[test]
fn expect_continue_and_half_close() {
    let server = server();
    let mut client = Client::connect(&server);
    client.send(
        b"POST /stream/echo HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
    );
    let end = client.until(0, b"\r\n\r\n").unwrap();
    assert_eq!(&client.pending[..end], b"HTTP/1.1 100 Continue\r\n\r\n");
    client.pending.drain(..end);
    client.send(b"body");
    // A client that has finished sending still gets its whole answer.
    client.stream.shutdown(Half::Write).unwrap();
    let reply = client.reply();
    assert_eq!((reply.status, &reply.body[..]), (200, &b"BODY"[..]));
    server.stop();
}

/// Some clients, Java's among them, offer by default to go on in HTTP/2. A
/// handler that does not take that up has an ordinary request before it,
/// whose body ends.
#[test]
fn an_offer_of_another_protocol_is_no_body() {
    let server = server();
    for (method, length) in [("GET", ""), ("POST", "Content-Length: 0\r\n")] {
        let mut client = Client::connect(&server);
        for _ in 0..2 {
            client.send(
                format!(
                    "{method} /stream/echo HTTP/1.1\r\nHost: x\r\n{length}\
                     Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
                     HTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"
                )
                .as_bytes(),
            );
            let reply = client.reply();
            assert_eq!((reply.status, &reply.body[..]), (200, &b""[..]));
            assert_eq!(reply.trailers, "x-total: 0\r\n");
        }
    }
    server.stop();
}

#[test]
fn a_client_that_leaves_cancels_its_handler() {
    let server = server();
    let mut client = Client::connect(&server);
    client.send(b"GET /stream/forever HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut reply = client.head();
    assert!(client.chunk(&mut reply).is_some());
    assert!(!CANCELLED.load(Ordering::SeqCst));
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !CANCELLED.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the handler was never stopped");
        std::thread::sleep(Duration::from_millis(5));
    }
    server.stop();
}

/// The same over TLS, where reads and writes share one connection state.
#[cfg(feature = "tls")]
fn curl_uploads_over_tls(file: &std::path::Path, body: &[u8]) {
    let secure = TestServer::start_tls(Config::default(), app);
    let output = Command::new("curl")
        .args(["-sS", "--http1.1", "--cacert"])
        .arg(common::fixture("cert.pem"))
        .args(["-X", "POST", "--data-binary"])
        .arg(format!("@{}", file.display()))
        .arg(format!(
            "https://localhost:{}/stream/echo",
            secure.addr.port()
        ))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout == body.to_ascii_uppercase(), "over TLS");
    secure.stop();
}

#[test]
fn curl_uploads_and_downloads() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: curl is not installed");
        return;
    }
    let server = server();
    let body: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("h1-stream-upload");
    std::fs::write(&file, &body).unwrap();
    let url = format!("http://{}/stream/echo", server.addr);
    for chunked in [false, true] {
        let mut curl = Command::new("curl");
        curl.args(["-sS", "--http1.1", "-X", "POST", "--data-binary"])
            .arg(format!("@{}", file.display()));
        if chunked {
            curl.args(["-H", "Transfer-Encoding: chunked"]);
        }
        // curl adds `Expect: 100-continue` to a large upload by itself.
        let output = curl.arg(&url).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout == body.to_ascii_uppercase(),
            "chunked {chunked}"
        );
    }
    #[cfg(feature = "tls")]
    curl_uploads_over_tls(&file, &body);

    let output = Command::new("curl")
        .args(["-sS", "--http1.0"])
        .arg(format!("http://{}/stream/big", server.addr))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout.len(), 5_000_000);
    server.stop();
}

/// Streaming routes on the router itself, and server-sent events.
fn routed() -> Router {
    async fn events(req: Request<'_>, _: BodyReader, response: ResponseWriter) {
        let mut events = Sse::start(response);
        let room = req.param("room").unwrap_or("").to_owned();
        let _ = events.comment("hello").await;
        for n in 0..3u32 {
            let text = format!("{room} {n}\nsecond line");
            let id = n.to_string();
            if events
                .send(&Event::data(&text).event("tick").id(&id))
                .await
                .is_err()
            {
                return;
            }
            kinetio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    async fn count(_: Request<'_>, mut body: BodyReader, mut response: ResponseWriter) {
        let (mut total, mut piece) = (0, Vec::new());
        while let Ok(n @ 1..) = body.read(&mut piece).await {
            total += n;
            piece.clear();
        }
        let _ = response.write(total.to_string().as_bytes()).await;
    }
    Router::new()
        .route(
            "/rooms/{room}/events",
            stream(Method::Get, events).post(async |_: Request<'_>| "posted"),
        )
        .route("/count", stream(Method::Post, count))
        .route("/plain", get(async |_: Request<'_>| "plain"))
}

#[test]
fn router_stream_routes_and_server_sent_events() {
    let server = TestServer::start(Config::default(), routed);
    let mut client = Client::connect(&server);
    client.send(b"GET /rooms/lobby/events HTTP/1.1\r\nHost: x\r\n\r\n");
    let reply = client.reply();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-type"), Some("text/event-stream"));
    assert_eq!(reply.header("cache-control"), Some("no-cache"));
    let mut expected = String::from(":hello\n\n");
    for n in 0..3 {
        expected.push_str(&format!(
            "event: tick\nid: {n}\ndata: lobby {n}\ndata: second line\n\n"
        ));
    }
    assert_eq!(String::from_utf8(reply.body).unwrap(), expected);
    // Each event goes out as it is sent; the greeting and the first
    // event, written without a pause between them, share a chunk.
    assert_eq!(reply.chunks.len(), 3);

    // The same path still routes its other methods the ordinary way.
    client.send(b"POST /rooms/lobby/events HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n");
    assert_eq!(client.reply().body, b"posted");
    client.send(b"DELETE /rooms/lobby/events HTTP/1.1\r\nHost: x\r\n\r\n");
    let reply = client.reply();
    assert_eq!(
        (reply.status, reply.header("allow")),
        (405, Some("GET, POST"))
    );

    // A streamed upload larger than the limit for buffered bodies.
    let body = vec![b'x'; 3_000_000];
    client.send(
        format!(
            "POST /count HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    client.send(&body);
    assert_eq!(client.reply().body, b"3000000");
    server.stop();
}

#[test]
fn a_method_cannot_be_both_streamed_and_buffered() {
    async fn sink(_: Request<'_>, _: BodyReader, _: ResponseWriter) {}
    let twice = Router::new()
        .route("/a", get(async |_: Request<'_>| "a"))
        .route("/a", stream(Method::Get, sink));
    assert!(twice.error().is_some());
    let together = Router::new().route(
        "/b",
        get(async |_: Request<'_>| "b").stream(Method::Get, sink),
    );
    assert!(together.error().is_some());
}
