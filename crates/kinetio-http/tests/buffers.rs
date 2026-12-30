//! What the buffers of a stream hold on to while it stays open: not the room
//! that one large message took, and not, piece by piece, all that ever went
//! through them. Ordinary messages still find their buffers ready.

#![allow(
    missing_docs,
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::client::Http2Client;
use kinetio_http::codec::h1::ChunkDecoder;
use kinetio_http::codec::h2::{ClientConfig, ClientConnection, ClientEvent, RequestHead};
use kinetio_http::compress::{gzip, Deflater};
use kinetio_http::grpc::{Call, Channel, GrpcService, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::routing::stream;
use kinetio_http::sse::{Event, Sse};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{
    ws, Config, HeaderList, Method, Request, Response, Router, Service, StatusCode,
};

/// The memory of the threads that count towards it.
#[derive(Default)]
struct Meter {
    /// Bytes in use.
    live: AtomicUsize,
    /// The most there have been.
    peak: AtomicUsize,
    /// How often memory was asked for.
    calls: AtomicU64,
}

impl Meter {
    /// A meter for one test, which runs beside others.
    fn new() -> &'static Meter {
        Box::leak(Box::default())
    }

    /// Count what this thread uses from now on.
    fn watch(&'static self) {
        METER.with(|meter| meter.set(Some(self)));
    }

    fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Look for the peak from here, which is returned.
    fn start(&self) -> usize {
        let live = self.live();
        self.peak.store(live, Ordering::SeqCst);
        live
    }

    fn peak(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }

    /// Wait until little more than `before` is in use.
    async fn settles(&self, before: usize, when: &str) {
        eventually(when, || {
            let more = self.live().saturating_sub(before);
            (more > SLACK).then(|| format!("{} KiB more are in use", more >> 10))
        })
        .await;
    }
}

thread_local! {
    static METER: Cell<Option<&'static Meter>> = const { Cell::new(None) };
}

/// Note that `freed` bytes were given back and `taken` were asked for.
fn count(freed: usize, taken: usize) {
    if let Some(meter) = METER.try_with(Cell::get).ok().flatten() {
        // Below zero while a thread frees what it had before it was watched.
        let change = taken.wrapping_sub(freed);
        let live = meter.live.fetch_add(change, Ordering::SeqCst);
        if taken > 0 {
            meter.calls.fetch_add(1, Ordering::SeqCst);
            meter
                .peak
                .fetch_max(live.wrapping_add(change), Ordering::SeqCst);
        }
    }
}

struct Counting;

// SAFETY: defers to the system allocator; the counter has no effect on
// the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(0, layout.size());
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(layout.size(), 0);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(layout.size(), new_size);
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// How long to wait for anything that should happen at once.
const PATIENCE: Duration = Duration::from_secs(10);

/// A large message.
const LARGE: usize = 8 << 20;

/// What may stay in use after one: a few buffers of up to 1 MiB each.
const SLACK: usize = 4 << 20;

/// Wait until `missing` finds nothing missing any more.
async fn eventually(when: &str, missing: impl Fn() -> Option<String>) {
    let start = Instant::now();
    while let Some(what) = missing() {
        assert!(start.elapsed() < PATIENCE, "{when}: {what}");
        kinetio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn run(test: impl Future<Output = ()>) {
    kinetio::Runtime::new().unwrap().block_on(test);
}

// ----- long streams ---------------------------------------------------------

/// What HTTP/2 lets a stream send before its receiver has said anything, and
/// what many clients leave it at. It opens in smaller steps than a queue
/// holds, so the queue never runs empty.
const WINDOW: usize = 64 * 1024;

const PIECE: usize = 100 * 1024;
const PIECES: usize = 640;

/// Sends many pieces, one after another, or counts what it is sent.
struct Pieces;

impl Service for Pieces {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut out: ResponseWriter) {
        out.send_head(StatusCode::OK, HeaderList::new());
        if req.path() == "/down" {
            let piece = vec![b'x'; PIECE];
            for _ in 0..PIECES {
                out.write(&piece).await.unwrap();
            }
        }
        let (mut got, mut buf) = (0, Vec::new());
        while body.read(&mut buf).await.unwrap() > 0 {
            got += buf.len();
            buf.clear();
        }
        out.write(got.to_string().as_bytes()).await.unwrap();
        out.finish(None);
    }
}

/// Read the answer to `GET /down` through a small window. Returns how long
/// it was.
fn read_all(server: &TestServer) -> usize {
    let mut tcp = TcpStream::connect(server.addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut client = ClientConnection::new(ClientConfig {
        stream_window: WINDOW as u32,
        ..ClientConfig::default()
    });
    let head = RequestHead {
        method: "GET",
        scheme: "http",
        authority: "t",
        path: "/down",
    };
    client.open(&head, [], true).unwrap();
    let (mut out, mut arrived, mut body) = (Vec::new(), Vec::new(), Vec::new());
    let mut got = 0;
    loop {
        out.clear();
        client.transmit(&mut out);
        tcp.write_all(&out).unwrap();
        let mut chunk = [0; 16 * 1024];
        let n = tcp.read(&mut chunk).unwrap();
        arrived.extend_from_slice(&chunk[..n]);
        let used = client.receive(&arrived);
        arrived.drain(..used);
        while let Some(event) = client.poll_event() {
            match event {
                ClientEvent::Data(id) => {
                    body.clear();
                    client.read(id, &mut body);
                    client.release(id, body.len());
                    got += body.len();
                }
                ClientEvent::End(_) => return got,
                ClientEvent::Reset(..) => panic!("reset after {got} bytes"),
                _ => {}
            }
        }
    }
}

/// A stream forgets what it has sent as it goes, even if it always has more
/// waiting: a download or an upload takes no more memory the longer it is.
#[test]
fn a_long_stream_is_not_kept() {
    let (server_side, client_side) = (Meter::new(), Meter::new());
    let mut config = Config::default();
    // The window of a streamed request.
    config.max_body_size = WINDOW;
    let server = TestServer::start(config, move || {
        server_side.watch();
        Pieces
    });

    let before = server_side.start();
    assert_eq!(read_all(&server), PIECES * PIECE + 1);
    let most = server_side.peak() - before;
    assert!(most < SLACK, "a download took {} KiB", most >> 10);

    run(async {
        client_side.watch();
        let client = Http2Client::connect(&format!("http://{}", server.addr), None)
            .await
            .unwrap();
        let before = client_side.start();
        let up = client
            .request("POST", "/up", &HeaderList::new(), false)
            .await
            .unwrap();
        let piece = vec![b'x'; PIECE];
        for _ in 0..PIECES {
            up.write(&piece).await.unwrap();
        }
        up.finish();
        let mut answer = Vec::new();
        while up.read(&mut answer).await.unwrap() > 0 {}
        assert_eq!(answer, (PIECES * PIECE).to_string().as_bytes());
        let most = client_side.peak() - before;
        assert!(most < SLACK, "an upload took {} KiB", most >> 10);
    });
    server.stop();
}

// ----- large messages -------------------------------------------------------

#[derive(Message, Default)]
pub struct Text {
    #[proto(1)]
    text: String,
}

impl Text {
    fn long(len: usize) -> Text {
        Text {
            text: "x".repeat(len),
        }
    }

    /// The message as gRPC-Web and Connect send it on a stream.
    fn framed(&self) -> Vec<u8> {
        let mut message = Vec::new();
        self.encode(&mut message);
        let mut out = vec![0];
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.append(&mut message);
        out
    }
}

/// Answers a message with one that is as long, but not before the test lets
/// it: a handler that works for a long time, and keeps nothing of the
/// request.
#[derive(Clone, Default)]
struct Talk {
    received: Arc<AtomicUsize>,
    answers: Arc<AtomicUsize>,
}

impl Talk {
    async fn answer(&self, len: usize) {
        let turn = self.received.fetch_add(1, Ordering::SeqCst) + 1;
        while self.answers.load(Ordering::SeqCst) < turn {
            kinetio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(len > 0);
    }

    /// Wait until the handler has message number `n`.
    async fn has_received(&self, n: usize) {
        eventually("the request", || {
            (self.received.load(Ordering::SeqCst) < n).then(|| format!("number {n} is missing"))
        })
        .await;
    }

    fn go_on(&self) {
        self.answers.fetch_add(1, Ordering::SeqCst);
    }
}

impl GrpcService for Talk {
    const NAME: &'static str = "test.Talk";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Stream" => {
                call.bidi(async |requests, sink| {
                    while let Some(Text { text }) = requests.message().await? {
                        let len = text.len();
                        drop(text);
                        self.answer(len).await;
                        sink.send(&Text::long(len)).await?;
                    }
                    Ok(())
                })
                .await
            }
            "Echo" | "Timed" => {
                call.bidi(async |requests, sink| {
                    if method == "Timed" {
                        requests.set_read_timeout(Some(PATIENCE));
                    }
                    while let Some(message) = requests.message().await? {
                        let message: Text = message;
                        sink.send(&message).await?;
                    }
                    Ok(())
                })
                .await
            }
            "Ask" => {
                call.unary(async |request: Text| {
                    let len = request.text.len();
                    drop(request);
                    self.answer(len).await;
                    Ok(Text::default())
                })
                .await
            }
            _ => Err(Status::unimplemented("no such method")),
        }
    }
}

/// A server for [`Talk`], which a new thread's meter watches.
fn talk(gzip: bool) -> (TestServer, Talk, &'static Meter) {
    let (talk, meter) = (Talk::default(), Meter::new());
    let service = talk.clone();
    let server = TestServer::start(Config::default(), move || {
        meter.watch();
        Routes::new()
            .max_message_size(2 * LARGE)
            .send_gzip(gzip)
            .add_service(service)
    });
    (server, talk, meter)
}

/// Over HTTP/2, at both ends of a gRPC stream, in both directions.
#[test]
fn a_large_message_leaves_no_room_behind() {
    for gzip in [false, true] {
        let (server, talk, server_side) = talk(gzip);
        let client_side = Meter::new();
        run(async {
            client_side.watch();
            let channel = Channel::connect(&format!("http://{}", server.addr))
                .await
                .unwrap()
                .max_message_size(2 * LARGE)
                .send_gzip(gzip);
            let mut call = channel.call("/test.Talk/Stream").await.unwrap();
            let mut before = (0, 0);
            for (turn, len) in [100, LARGE, 100].into_iter().enumerate() {
                let request = Text::long(len);
                call.send(&request).await.unwrap();
                drop(request);
                talk.has_received(turn + 1).await;
                if turn > 0 {
                    server_side
                        .settles(before.0, "the server at work on a request")
                        .await;
                    client_side
                        .settles(before.1, "the client that sent it")
                        .await;
                }
                talk.go_on();
                let answer: Text = call.message().await.unwrap().unwrap();
                assert_eq!(answer.text.len(), len);
                drop(answer);
                if turn > 0 {
                    server_side
                        .settles(before.0, "the server after the answer")
                        .await;
                    client_side
                        .settles(before.1, "the client after the answer")
                        .await;
                } else {
                    before = (server_side.live(), client_side.live());
                }
            }

            // A call with one request holds on to nothing of it either.
            let unary = kinetio::spawn(async move {
                let request = Text::long(LARGE);
                channel.unary::<_, Text>("/test.Talk/Ask", &request).await
            });
            talk.has_received(4).await;
            server_side
                .settles(before.0, "the server at work on a call")
                .await;
            talk.go_on();
            unary.await.unwrap().unwrap();
        });
        server.stop();
    }
}

/// An HTTP/2 server that says it takes frames and streams of any size, and
/// drops all that comes.
fn swallow() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        let hello = [
            // SETTINGS, with a window and frames as large as they may be.
            &[0, 0, 12, 4, 0, 0, 0, 0, 0][..],
            &[0, 4, 0x7f, 0xff, 0xff, 0xff, 0, 5, 0, 0xff, 0xff, 0xff],
            // The client's own are fine.
            &[0, 0, 0, 4, 1, 0, 0, 0, 0],
            // WINDOW_UPDATE for the connection.
            &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0, 0],
        ];
        tcp.write_all(&hello.concat()).unwrap();
        // Until the client leaves.
        let _ = std::io::copy(&mut tcp, &mut std::io::sink());
    });
    addr
}

/// A client that may send a large message in one frame writes it in one go.
#[test]
fn a_large_frame_leaves_no_room_behind() {
    let meter = Meter::new();
    run(async {
        meter.watch();
        let client = Http2Client::connect(&format!("http://{}", swallow()), None)
            .await
            .unwrap();
        let request = client
            .request("POST", "/", &HeaderList::new(), false)
            .await
            .unwrap();
        let before = meter.start();
        let message = vec![b'x'; LARGE];
        request.write(&message).await.unwrap();
        // Waits until all but a little of the first has been sent.
        request.write(b"x").await.unwrap();
        drop(message);
        // The message, what waits of it and what is being written.
        let most = meter.peak() - before;
        assert!(most > 5 * LARGE / 2, "it was sent in pieces");
        meter.settles(before, "after a large frame").await;
    });
}

/// `bytes` as one chunk of a body.
fn chunk(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", bytes.len()).into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn base64(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for group in bytes.chunks(3) {
        let n = (0..3).fold(0, |n, i| n << 8 | u32::from(*group.get(i).unwrap_or(&0)));
        for i in 0..4 {
            out.push(if i <= group.len() {
                match (n >> (18 - 6 * i) & 63) as u8 {
                    n @ 0..26 => b'A' + n,
                    n @ 26..52 => b'a' + n - 26,
                    n @ 52..62 => b'0' + n - 52,
                    62 => b'+',
                    _ => b'/',
                }
            } else {
                b'='
            });
        }
    }
    out
}

/// A client that keeps a request over HTTP/1.1 open.
struct Raw {
    tcp: TcpStream,
    arrived: Vec<u8>,
    chunks: ChunkDecoder,
}

impl Raw {
    fn open(server: &TestServer, head: &str) -> Raw {
        let tcp = TcpStream::connect(server.addr).unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut raw = Raw {
            tcp,
            arrived: Vec::new(),
            chunks: ChunkDecoder::new(),
        };
        raw.send(head.replace('\n', "\r\n").as_bytes());
        raw
    }

    fn send(&mut self, bytes: &[u8]) {
        self.tcp.write_all(bytes).unwrap();
    }

    fn read(&mut self) {
        let mut buf = vec![0; 256 * 1024];
        let n = self.tcp.read(&mut buf).unwrap();
        assert!(n > 0, "the server closed the connection");
        self.arrived.extend_from_slice(&buf[..n]);
    }

    fn head(&mut self) -> String {
        loop {
            if let Some(end) = self.arrived.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = self.arrived.drain(..end + 4).collect();
                return String::from_utf8(head).unwrap();
            }
            self.read();
        }
    }

    /// The next `len` bytes of an answer that comes in chunks.
    fn body(&mut self, len: usize) -> Vec<u8> {
        let mut body = Vec::new();
        while body.len() < len {
            let used = self.chunks.decode(&self.arrived, &mut body, len).unwrap();
            self.arrived.drain(..used);
            if body.len() < len {
                self.read();
            }
        }
        body
    }

    /// The next `len` bytes of an answer that comes as it is.
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        while self.arrived.len() < len {
            self.read();
        }
        self.arrived.drain(..len).collect()
    }
}

/// gRPC-Web over HTTP/1.1, as bytes and in base64.
#[test]
fn a_large_message_leaves_no_room_behind_over_http1() {
    for text in [false, true] {
        let (server, talk, meter) = talk(false);
        run(async {
            let kind = if text { "-text" } else { "" };
            let mut client = Raw::open(
                &server,
                &format!(
                    "POST /test.Talk/Stream HTTP/1.1\nHost: t\n\
                     Content-Type: application/grpc-web{kind}+proto\n\
                     Transfer-Encoding: chunked\n\n"
                ),
            );
            let mut before = 0;
            for (turn, len) in [99, LARGE, 99].into_iter().enumerate() {
                let mut message = Text::long(len).framed();
                if text {
                    message = base64(&message);
                }
                client.send(&chunk(&message));
                talk.has_received(turn + 1).await;
                if turn > 0 {
                    meter.settles(before, "at work on a request").await;
                }
                talk.go_on();
                if turn == 0 {
                    assert!(client.head().starts_with("HTTP/1.1 200 "));
                }
                assert!(client.body(message.len()) == message);
                if turn > 0 {
                    meter.settles(before, "after the answer").await;
                } else {
                    before = meter.live();
                }
            }
        });
        server.stop();
    }
}

/// A Connect call, whose request is the whole body, as it is and compressed.
#[test]
fn a_whole_body_leaves_no_room_behind() {
    let encode = |len| {
        let mut message = Vec::new();
        Text::long(len).encode(&mut message);
        message
    };
    let mut zipped = Vec::new();
    gzip(&mut Deflater::new(), &encode(LARGE), &mut zipped);
    let requests = [
        ("identity", encode(100)),
        ("identity", encode(LARGE)),
        ("gzip", zipped),
    ];
    let (server, talk, meter) = talk(false);
    run(async {
        let mut before = 0;
        for (turn, (encoding, body)) in requests.iter().enumerate() {
            let mut client = Raw::open(
                &server,
                &format!(
                    "POST /test.Talk/Ask HTTP/1.1\nHost: t\nContent-Type: application/proto\n\
                     Content-Encoding: {encoding}\nContent-Length: {}\n\n",
                    body.len()
                ),
            );
            client.send(body);
            talk.has_received(turn + 1).await;
            if turn > 0 {
                meter.settles(before, encoding).await;
            } else {
                before = meter.live();
            }
            talk.go_on();
            assert!(client.head().starts_with("HTTP/1.1 200 "));
        }
    });
    server.stop();
}

/// A WebSocket and a stream of events, which stay open longer still.
#[test]
fn sockets_and_events_leave_no_room_behind() {
    static SENT: AtomicUsize = AtomicUsize::new(0);

    async fn socket(req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        let mut socket = ws::accept(&req, body, response).unwrap();
        socket.set_max_message(2 * LARGE);
        while let Ok(Some(message)) = socket.recv().await {
            socket.send(&message).await.unwrap();
        }
    }

    async fn events(_: Request<'_>, _: BodyReader, response: ResponseWriter) {
        let mut events = Sse::start(response);
        for len in [100, LARGE] {
            let data = "x".repeat(len);
            events.send(&Event::data(&data)).await.unwrap();
            drop(data);
            SENT.fetch_add(1, Ordering::SeqCst);
        }
        // More of them come when there is something to tell.
        std::future::pending::<()>().await;
    }

    let meter = Meter::new();
    let server = TestServer::start(Config::default(), move || {
        meter.watch();
        Router::new()
            .route("/socket", stream(Method::Get, socket))
            .route("/events", stream(Method::Get, events))
    });
    run(async {
        let mut client = Raw::open(
            &server,
            "GET /socket HTTP/1.1\nHost: t\nConnection: upgrade\nUpgrade: websocket\n\
             Sec-WebSocket-Version: 13\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\n\n",
        );
        assert!(client.head().starts_with("HTTP/1.1 101 "));
        let before = meter.live();
        for len in [LARGE, 100_000] {
            // A binary message, masked with zeros.
            let mut frame = vec![0x82, 0xff];
            frame.extend_from_slice(&(len as u64).to_be_bytes());
            frame.extend_from_slice(&[0; 4]);
            frame.resize(frame.len() + len, b'x');
            client.send(&frame);
            // The answer has no mask.
            let head = client.bytes(10);
            assert_eq!(head[..2], [0x82, 127]);
            assert!(client.bytes(len) == vec![b'x'; len]);
            meter.settles(before, "a socket after a message").await;
        }

        let mut client = Raw::open(&server, "GET /events HTTP/1.1\nHost: t\n\n");
        assert!(client.head().starts_with("HTTP/1.1 200 "));
        for len in [100, LARGE] {
            let event = client.body("data: \n\n".len() + len);
            assert!(event.starts_with(b"data: xxx") && event.ends_with(b"x\n\n"));
        }
        eventually("the last event", || {
            (SENT.load(Ordering::SeqCst) < 2).then(|| "is still being sent".to_owned())
        })
        .await;
        meter.settles(before, "a stream of events").await;
    });
    server.stop();
}

/// Once the buffers have grown to what the messages need, all the memory
/// that is asked for is that of the messages' own texts, also when a stream
/// has a limit on how long it may be silent.
#[test]
fn ordinary_messages_find_their_buffers_ready() {
    const ROUNDS: u64 = 100;
    let (server, _, meter) = talk(false);
    let check = |before: u64, len: usize| {
        let calls = meter.calls() - before;
        assert!(calls >= ROUNDS, "the meter does not see the server");
        // Which buffer meets which message varies, so one may still grow.
        assert!(
            calls < ROUNDS + ROUNDS / 10,
            "{calls} times for {ROUNDS} messages of {len} bytes"
        );
    };
    run(async {
        let channel = Channel::connect(&format!("http://{}", server.addr))
            .await
            .unwrap();
        for path in ["/test.Talk/Echo", "/test.Talk/Timed"] {
            let mut call = channel.call::<Text, Text>(path).await.unwrap();
            // Longer ones make the connection's own buffer grow, which it
            // does not keep: it has no more than 64 KiB when it is idle.
            for len in [100, 10_000, 30_000] {
                let message = Text::long(len);
                let mut before = 0;
                for turn in 0..2 * ROUNDS {
                    if turn == ROUNDS {
                        before = meter.calls();
                    }
                    call.send(&message).await.unwrap();
                    let answer = call.message().await.unwrap().unwrap();
                    assert_eq!(answer.text.len(), len);
                }
                check(before, len);
            }
        }

        let mut client = Raw::open(
            &server,
            "POST /test.Talk/Echo HTTP/1.1\nHost: t\n\
             Content-Type: application/grpc-web+proto\nTransfer-Encoding: chunked\n\n",
        );
        for len in [100, 10_000, 500_000] {
            let message = Text::long(len).framed();
            let request = chunk(&message);
            let mut before = 0;
            for turn in 0..2 * ROUNDS {
                if turn == ROUNDS {
                    before = meter.calls();
                }
                client.send(&request);
                if len == 100 && turn == 0 {
                    client.head();
                }
                assert!(client.body(message.len()) == message);
            }
            check(before, len);
        }
    });
    server.stop();
}
