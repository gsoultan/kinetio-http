//! WebSocket end to end: gorilla/websocket as an independent client
//! where Go is installed, and a hand-built client for the frames a
//! well-behaved one never sends.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::routing::{get, stream};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::ws::{self, Message};
use kinetio_http::{Config, Method, Request, Router};

/// How many handlers saw their client vanish.
static DISCONNECTS: AtomicUsize = AtomicUsize::new(0);

async fn echo(req: Request<'_>, body: BodyReader, response: ResponseWriter) {
    let Some(mut socket) = ws::accept_with_protocols(&req, body, response, &["chat", "other"])
    else {
        return;
    };
    loop {
        let message = match socket.recv().await {
            Ok(Some(message)) => message,
            Ok(None) => return,
            Err(ws::Error::Disconnected) => {
                DISCONNECTS.fetch_add(1, Ordering::SeqCst);
                return;
            }
            Err(_) => return,
        };
        match &message {
            Message::Text(text) if text == "bye" => {
                return socket.close(4001, "as asked").await;
            }
            Message::Text(text) if text.starts_with("count ") => {
                let n: u32 = text["count ".len()..].parse().unwrap();
                for i in 0..n {
                    socket.send_text(&i.to_string()).await.unwrap();
                }
                socket.ping(b"server ping").await.unwrap();
            }
            _ => {
                if socket.send(&message).await.is_err() {
                    return;
                }
            }
        }
    }
}

fn app() -> Router {
    Router::new()
        .route("/echo", stream(Method::Get, echo))
        .route("/plain", get(async |_: Request<'_>| "plain"))
}

#[test]
fn gorilla_client() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ws-go");
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ws-go");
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
    let server = TestServer::start(Config::default(), app);
    let run = Command::new(&client)
        .arg(server.addr.to_string())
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

/// A client that sends exactly the bytes it is told to.
struct Raw {
    stream: TcpStream,
    pending: Vec<u8>,
}

const HANDSHAKE: &str = "GET /echo HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
    Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\n\
    Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

impl Raw {
    fn connect(server: &TestServer) -> Raw {
        let stream = TcpStream::connect(server.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        Raw {
            stream,
            pending: Vec::new(),
        }
    }

    /// Connect and complete the handshake.
    fn open(server: &TestServer) -> Raw {
        let mut raw = Raw::connect(server);
        let head = raw.request(HANDSHAKE);
        assert!(
            head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{head}"
        );
        assert!(head.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(
            head.contains("upgrade: websocket\r\n") && head.contains("connection: upgrade\r\n")
        );
        assert!(!head.contains("transfer-encoding") && !head.contains("content-length"));
        raw
    }

    fn fill(&mut self) -> usize {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.stream.read(&mut chunk).unwrap_or(0);
        self.pending.extend_from_slice(&chunk[..n]);
        n
    }

    /// Send an HTTP request and read the response head.
    fn request(&mut self, request: &str) -> String {
        self.stream.write_all(request.as_bytes()).unwrap();
        loop {
            if let Some(p) = self.pending.windows(4).position(|w| w == b"\r\n\r\n") {
                return String::from_utf8(self.pending.drain(..p + 4).collect()).unwrap();
            }
            assert!(self.fill() > 0, "closed before a response head");
        }
    }

    /// Send a masked frame whose first byte is `first`.
    fn frame(&mut self, first: u8, payload: &[u8]) {
        self.stream.write_all(&masked(first, payload)).unwrap();
    }

    /// Read one frame from the server: its first byte and payload.
    /// `None` if the connection closed instead.
    fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        loop {
            if self.pending.len() >= 2 {
                assert_eq!(self.pending[1] & 0x80, 0, "server frames are not masked");
                let (len, at) = match self.pending[1] {
                    126 if self.pending.len() >= 4 => (
                        u16::from_be_bytes([self.pending[2], self.pending[3]]) as usize,
                        4,
                    ),
                    127 if self.pending.len() >= 10 => (
                        u64::from_be_bytes(self.pending[2..10].try_into().unwrap()) as usize,
                        10,
                    ),
                    short if short < 126 => (short as usize, 2),
                    _ => (usize::MAX / 2, 0),
                };
                if self.pending.len() >= at + len {
                    let first = self.pending[0];
                    let payload = self.pending[at..at + len].to_vec();
                    self.pending.drain(..at + len);
                    return Some((first, payload));
                }
            }
            if self.fill() == 0 {
                return None;
            }
        }
    }

    /// Expect a close frame with `code`, then the end of the connection.
    fn expect_close(&mut self, code: u16) {
        let (first, payload) = self.read().expect("closed without a close frame");
        assert_eq!(first, 0x88);
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), code);
        // The server waits for our close, or gives up when we leave.
        self.frame(0x88, &code.to_be_bytes());
        assert!(self.read().is_none(), "the connection stayed open");
    }
}

fn masked(first: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut out = vec![first];
    match payload.len() {
        n @ 0..=125 => out.push(0x80 | n as u8),
        n @ 126..=65535 => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&mask);
    out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

#[test]
fn fragments_pings_and_bytes_one_at_a_time() {
    let server = TestServer::start(Config::default(), app);
    let mut raw = Raw::open(&server);
    // A text message in three fragments with a ping in the middle: the
    // pong comes first, then the message whole.
    raw.frame(0x01, b"frag");
    raw.frame(0x00, b"men");
    raw.frame(0x89, b"mid");
    raw.frame(0x80, b"ted");
    assert_eq!(raw.read().unwrap(), (0x8A, b"mid".to_vec()));
    assert_eq!(raw.read().unwrap(), (0x81, b"fragmented".to_vec()));
    // An unasked-for pong is ignored.
    raw.frame(0x8A, b"");

    // Frames may arrive in any number of pieces.
    let mut wire = masked(0x82, &[7u8; 300]);
    wire.extend_from_slice(&masked(0x81, "héllo".as_bytes()));
    for byte in wire {
        raw.stream.write_all(&[byte]).unwrap();
    }
    assert_eq!(raw.read().unwrap(), (0x82, vec![7u8; 300]));
    assert_eq!(raw.read().unwrap(), (0x81, "héllo".as_bytes().to_vec()));

    // Closing without a status code is answered in kind.
    raw.frame(0x88, b"");
    let (first, payload) = raw.read().unwrap();
    assert_eq!((first, &payload[..]), (0x88, &1000u16.to_be_bytes()[..]));
    assert!(raw.read().is_none());
    server.stop();
}

#[test]
fn protocol_violations_end_the_connection() {
    let server = TestServer::start(Config::default(), app);
    let cases: [(&str, Vec<u8>, u16); 9] = [
        ("unmasked", vec![0x81, 0x02, b'h', b'i'], 1002),
        ("reserved bit", masked(0xC1, b"hi"), 1002),
        ("unknown opcode", masked(0x83, b"hi"), 1002),
        ("continuation of nothing", masked(0x80, b"hi"), 1002),
        ("fragmented ping", masked(0x09, b"hi"), 1002),
        ("close with one byte", masked(0x88, b"x"), 1002),
        (
            "close with a reserved code",
            masked(0x88, &1005u16.to_be_bytes()),
            1002,
        ),
        ("text that is not UTF-8", masked(0x81, &[0xFF, 0xFE]), 1007),
        (
            "more than the limit",
            masked(0x82, &[0u8; 8])[..10].to_vec(),
            0,
        ),
    ];
    for (name, wire, code) in cases {
        let mut raw = Raw::open(&server);
        if code == 0 {
            // A frame that announces two mebibytes is refused before
            // its payload arrives.
            raw.stream
                .write_all(&[0x82, 0xFF, 0, 0, 0, 0, 0, 0x20, 0, 0, 1, 2, 3, 4])
                .unwrap();
            raw.expect_close(1009);
            continue;
        }
        raw.stream.write_all(&wire).unwrap();
        let (first, payload) = raw
            .read()
            .unwrap_or_else(|| panic!("{name}: no close frame"));
        assert_eq!(first, 0x88, "{name}");
        assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), code, "{name}");
    }
    // A new message inside an unfinished one.
    let mut raw = Raw::open(&server);
    raw.frame(0x01, b"start");
    raw.frame(0x81, b"another");
    raw.expect_close(1002);
    server.stop();
}

#[test]
fn handshakes_that_are_refused() {
    let server = TestServer::start(Config::default(), app);
    let cases = [
        // Not an upgrade at all.
        ("GET /echo HTTP/1.1\r\nHost: x\r\n\r\n".to_owned(), "426"),
        (HANDSHAKE.replace("Version: 13", "Version: 8"), "426"),
        (
            HANDSHAKE.replace("Upgrade: websocket", "Upgrade: h2c"),
            "426",
        ),
        (
            HANDSHAKE.replace("dGhlIHNhbXBsZSBub25jZQ==", "short"),
            "400",
        ),
        (HANDSHAKE.replace("Sec-WebSocket-Key", "X-Key"), "400"),
    ];
    for (request, status) in cases {
        let mut raw = Raw::connect(&server);
        let head = raw.request(&request);
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status} ")),
            "{request}\n{head}"
        );
        if status == "426" {
            assert!(head.contains("sec-websocket-version: 13\r\n"), "{head}");
        }
    }
    // A handshake to a route that is not a stream is an ordinary request.
    let mut raw = Raw::connect(&server);
    let head = raw.request(&HANDSHAKE.replace("/echo", "/plain"));
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    server.stop();
}

#[test]
fn a_client_that_vanishes_is_noticed() {
    let server = TestServer::start(Config::default(), app);
    let before = DISCONNECTS.load(Ordering::SeqCst);
    let mut raw = Raw::open(&server);
    raw.frame(0x81, b"hello");
    assert_eq!(raw.read().unwrap(), (0x81, b"hello".to_vec()));
    drop(raw);
    let deadline = Instant::now() + Duration::from_secs(10);
    while DISCONNECTS.load(Ordering::SeqCst) == before {
        assert!(Instant::now() < deadline, "the handler never noticed");
        std::thread::sleep(Duration::from_millis(5));
    }
    server.stop();
}
