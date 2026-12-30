//! How long a gRPC stream that is being read may bring nothing. The time
//! counts from the last byte, not from the last message, at both ends. And
//! how long a call may take, headers and all.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::{pending, poll_fn, Future};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio::time::{sleep, timeout};
use kinetio_http::client::{Http2Client, Http2Stream};
use kinetio_http::grpc::{Call, Channel, Code, GrpcService, Routes, Sink, Status, Streaming};
use kinetio_http::protobuf::Message;
use kinetio_http::routing::stream;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, HeaderList, Method, Request, Router, StatusCode};

/// How long to wait for anything that should happen.
const PATIENCE: Duration = Duration::from_secs(10);

/// How long the messages are.
const LEN: usize = 1000;

/// Run `test` with a limit. On a busy machine a pause can turn out much
/// longer than it was meant to be, so what fails is tried again with limits
/// that leave more room.
fn with_limit(test: impl Fn(Duration) -> Result<(), String>) {
    let mut limit = Duration::from_millis(300);
    while let Err(why) = test(limit) {
        assert!(limit < Duration::from_secs(2), "{why}");
        limit *= 3;
    }
}

fn run<T>(test: impl Future<Output = T>) -> T {
    kinetio::Runtime::new().unwrap().block_on(test)
}

/// Pass on `bytes` so slowly that it takes twice the limit, but without a
/// pause of more than a tenth of it.
async fn trickle(bytes: &[u8], limit: Duration, mut write: impl AsyncFnMut(&[u8])) {
    for piece in bytes.chunks(bytes.len().div_ceil(20)) {
        write(piece).await;
        sleep(limit / 10).await;
    }
}

#[derive(Message, Default)]
pub struct Text {
    #[proto(1)]
    text: String,
}

fn message() -> Text {
    Text {
        text: "x".repeat(LEN),
    }
}

/// [`message`] as it goes over the wire.
fn encoded() -> Vec<u8> {
    let mut out = Vec::new();
    message().encode(&mut out);
    out
}

/// [`encoded`] with the prefix that it has in a stream.
fn framed() -> Vec<u8> {
    let message = encoded();
    let mut out = vec![0];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(&message);
    out
}

// ----- the server reads -----------------------------------------------------

/// Whether [`Lengths::held`] waits for its message, and whether that has
/// been sent.
static WAITING: AtomicBool = AtomicBool::new(false);
static SENT: AtomicBool = AtomicBool::new(false);

/// Says how long each message is, once it has all of it.
struct Lengths {
    limit: Duration,
}

fn answer(message: &Text) -> Text {
    Text {
        text: format!("got {} bytes", message.text.len()),
    }
}

impl GrpcService for Lengths {
    const NAME: &'static str = "test.Lengths";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        if method == "One" {
            return call.unary(async |text| Ok(answer(&text))).await;
        }
        call.bidi(async |requests: &mut Streaming<Text>, sink| {
            match method {
                "Limited" => requests.set_read_timeout(Some(self.limit)),
                "Unlimited" => requests.set_read_timeout(None),
                "Held" => return self.held(requests, sink).await,
                _ => return impatient(requests, sink).await,
            }
            while let Some(text) = requests.message().await? {
                sink.send(&answer(&text)).await?;
            }
            Ok(())
        })
        .await
    }
}

impl Lengths {
    /// Starts to wait, and then keeps its core from everything else until
    /// the time is up.
    async fn held(
        &self,
        requests: &mut Streaming<Text>,
        sink: &mut Sink<'_, Text>,
    ) -> Result<(), Status> {
        requests.set_read_timeout(Some(self.limit));
        let mut next = pin!(requests.message());
        poll_fn(|cx| {
            assert!(next.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        WAITING.store(true, Ordering::SeqCst);
        while !SENT.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(self.limit);
        let text = next.await?.unwrap_or_default();
        sink.send(&answer(&text)).await
    }
}

/// Gives up its wait again and again, like a loop that waits for something
/// else as well.
async fn impatient(
    requests: &mut Streaming<Text>,
    sink: &mut Sink<'_, Text>,
) -> Result<(), Status> {
    loop {
        let wait = timeout(Duration::from_millis(1), requests.message());
        if let Ok(text) = wait.await {
            return sink.send(&answer(&text?.unwrap_or_default())).await;
        }
    }
}

/// A server for [`Lengths`], with `limit` for its streams that want one, and
/// `for_all` for every call.
fn lengths(limit: Duration, for_all: Option<Duration>) -> TestServer {
    TestServer::start(Config::default(), move || {
        let mut routes = Routes::new();
        if let Some(limit) = for_all {
            routes = routes.read_timeout(limit);
        }
        routes.add_service(Lengths { limit })
    })
}

/// How a request gets to the server.
#[derive(Clone, Copy, Debug)]
enum Way {
    /// gRPC over HTTP/2.
    Grpc,
    /// gRPC-Web over HTTP/1.1.
    Web,
    /// Connect over HTTP/1.1, for one request and one answer.
    Connect,
}

/// A caller that sends its request piece by piece.
struct Caller {
    wire: Wire,
    /// What came back and has not been looked at.
    heard: Vec<u8>,
}

enum Wire {
    Http1(TcpStream),
    Http2(Http2Stream),
}

impl Caller {
    async fn open(server: &TestServer, method: &str, way: Way) -> Caller {
        let path = format!("/test.Lengths/{method}");
        let wire = if let Way::Grpc = way {
            let url = format!("http://{}", server.addr);
            let client = Http2Client::connect(&url, None).await.unwrap();
            let mut headers = HeaderList::new();
            headers.insert("content-type", "application/grpc").unwrap();
            let request = client.request("POST", &path, &headers, false).await;
            Wire::Http2(request.unwrap())
        } else {
            let mut tcp = TcpStream::connect(server.addr).unwrap();
            tcp.set_read_timeout(Some(PATIENCE)).unwrap();
            tcp.set_nodelay(true).unwrap();
            let body = if let Way::Web = way {
                "Content-Type: application/grpc-web+proto\r\nTransfer-Encoding: chunked".to_owned()
            } else {
                let len = encoded().len();
                format!("Content-Type: application/proto\r\nContent-Length: {len}")
            };
            let head = format!("POST {path} HTTP/1.1\r\nHost: t\r\n{body}\r\n\r\n");
            tcp.write_all(head.as_bytes()).unwrap();
            Wire::Http1(tcp)
        };
        Caller {
            wire,
            heard: Vec::new(),
        }
    }

    async fn send(&mut self, bytes: &[u8]) {
        match &mut self.wire {
            // It fails when the server has given up already.
            Wire::Http1(tcp) => drop(tcp.write_all(bytes)),
            Wire::Http2(stream) => drop(stream.write(bytes).await),
        }
    }

    /// Read until `what` has come, or say what came instead. Headers are
    /// taken as `name:value`, without a space.
    async fn hears(&mut self, what: &str) -> Result<(), String> {
        let mut ended = false;
        loop {
            let heard = String::from_utf8_lossy(&self.heard).replace(": ", ":");
            if heard.contains(what) {
                self.heard.clear();
                return Ok(());
            }
            if ended {
                return Err(format!("{heard:?} instead of {what:?}"));
            }
            match &mut self.wire {
                Wire::Http1(tcp) => {
                    let mut buf = [0; 4096];
                    let n = match tcp.read(&mut buf) {
                        Ok(n) => n,
                        // It gave up while there was more to send.
                        Err(error) if error.kind() == ErrorKind::ConnectionReset => 0,
                        Err(error) => panic!("no answer in time: {error}"),
                    };
                    self.heard.extend_from_slice(&buf[..n]);
                    ended = n == 0;
                }
                Wire::Http2(stream) => {
                    let read = timeout(PATIENCE, stream.read(&mut self.heard)).await;
                    if !matches!(read.expect("an answer in time"), Ok(1..)) {
                        ended = true;
                        self.heard
                            .extend_from_slice(outcome(stream).await.as_bytes());
                    }
                }
            }
        }
    }
}

/// How an answer ended, as gRPC-Web writes it: its trailers, or its headers
/// if there is nothing else.
async fn outcome(stream: &Http2Stream) -> String {
    let fields = match stream.trailers() {
        Some(trailers) => trailers,
        None => match stream.response().await {
            Ok((_, headers)) => headers,
            Err(error) => return error.to_string(),
        },
    };
    let lines = fields
        .iter()
        .map(|(name, value)| format!("{name}:{value}\r\n"));
    lines.collect()
}

/// The request as `way` sends it. Over HTTP/1.1 a message in a stream is one
/// chunk, of which any part may come at a time.
fn request(way: Way) -> Vec<u8> {
    match way {
        Way::Grpc => framed(),
        Way::Web => {
            let message = framed();
            let mut chunk = format!("{:x}\r\n", message.len()).into_bytes();
            chunk.extend_from_slice(&message);
            chunk.extend_from_slice(b"\r\n");
            chunk
        }
        Way::Connect => encoded(),
    }
}

/// Send `method` a request that takes twice the limit, which it answers, and
/// one that stops half way, which it gives up on.
fn a_slow_and_a_silent_caller(way: Way, method: &str, limit: Duration) -> Result<(), String> {
    let for_all = (method == "One").then_some(limit);
    let server = lengths(limit, for_all);
    let result = run(async {
        let request = request(way);
        let mut caller = Caller::open(&server, method, way).await;
        trickle(&request, limit, async |piece| caller.send(piece).await).await;
        caller.hears(&format!("got {LEN} bytes")).await?;

        if method == "One" {
            caller = Caller::open(&server, method, way).await;
        }
        let start = Instant::now();
        caller.send(&request[..request.len() / 2]).await;
        let why = format!("nothing arrived for {limit:?}");
        let end = match way {
            Way::Connect => format!(r#""deadline_exceeded","message":"{why}""#),
            _ => format!("grpc-status:4\r\ngrpc-message:{why}"),
        };
        caller.hears(&end).await?;
        if start.elapsed() < limit {
            return Err(format!("given up after {:?}", start.elapsed()));
        }
        Ok(())
    });
    server.stop();
    result
}

#[test]
fn a_slow_stream_of_requests_is_not_silent() {
    for way in [Way::Grpc, Way::Web] {
        with_limit(|limit| a_slow_and_a_silent_caller(way, "Limited", limit));
    }
}

/// The limit for all of a server's calls, whatever their shape.
#[test]
fn a_slow_request_is_not_silent() {
    for way in [Way::Grpc, Way::Web, Way::Connect] {
        with_limit(|limit| a_slow_and_a_silent_caller(way, "One", limit));
    }
}

/// A stream may be exempt from the limit for all calls.
#[test]
fn a_stream_may_be_quiet_for_longer() {
    let limit = Duration::from_millis(50);
    let server = lengths(limit, Some(limit));
    run(async {
        for way in [Way::Grpc, Way::Web] {
            let mut caller = Caller::open(&server, "Unlimited", way).await;
            sleep(4 * limit).await;
            caller.send(&request(way)).await;
            caller.hears(&format!("got {LEN} bytes")).await.unwrap();
        }
    });
    server.stop();
}

/// A wait that is given up loses nothing: the next one goes on with it.
#[test]
fn a_wait_may_be_given_up() {
    let server = lengths(PATIENCE, None);
    run(async {
        for way in [Way::Grpc, Way::Web, Way::Connect] {
            let request = request(way);
            let mut caller = Caller::open(&server, "Impatient", way).await;
            trickle(&request, Duration::from_millis(50), async |piece| {
                caller.send(piece).await
            })
            .await;
            caller.hears(&format!("got {LEN} bytes")).await.unwrap();
        }
    });
    server.stop();
}

/// Bytes that came in time count, even if the server had no time to look.
#[test]
fn a_core_that_was_held_up_is_no_silence() {
    for way in [Way::Grpc, Way::Web] {
        for flag in [&WAITING, &SENT] {
            flag.store(false, Ordering::SeqCst);
        }
        let server = lengths(Duration::from_millis(200), None);
        run(async {
            let mut caller = Caller::open(&server, "Held", way).await;
            let start = Instant::now();
            while !WAITING.load(Ordering::SeqCst) {
                assert!(start.elapsed() < PATIENCE);
                sleep(Duration::from_millis(1)).await;
            }
            caller.send(&request(way)).await;
            // An HTTP/2 stream hands its bytes to a task that writes them.
            sleep(Duration::from_millis(20)).await;
            SENT.store(true, Ordering::SeqCst);
            caller.hears(&format!("got {LEN} bytes")).await.unwrap();
        });
        server.stop();
    }
}

// ----- the client reads -----------------------------------------------------

/// The limit of a call, which its metadata carries for the server's part.
const LIMIT: &str = "x-limit-ms";

/// Start an answer, and say what the caller's limit is.
fn start(req: &Request<'_>, out: &mut ResponseWriter) -> Duration {
    let mut headers = HeaderList::new();
    headers.insert("content-type", "application/grpc").unwrap();
    out.send_head(StatusCode::OK, headers);
    Duration::from_millis(req.header(LIMIT).unwrap().parse().unwrap())
}

/// Answers with a message that takes twice the limit, and with one that stops
/// half way.
async fn slowly(req: Request<'_>, _: BodyReader, mut out: ResponseWriter) {
    let limit = start(&req, &mut out);
    let message = framed();
    trickle(&message, limit, async |piece| {
        let _ = out.write(piece).await;
    })
    .await;
    let _ = out.write(&message[..LEN / 2]).await;
    pending().await
}

/// Answers a third of the limit after it has been asked something.
async fn pondering(req: Request<'_>, mut body: BodyReader, mut out: ResponseWriter) {
    let limit = start(&req, &mut out);
    let _ = body.read(&mut Vec::new()).await;
    sleep(limit / 3).await;
    let _ = out.write(&framed()).await;
    pending().await
}

async fn never(_: Request<'_>, _body: BodyReader, _out: ResponseWriter) {
    pending().await
}

/// A server whose answers take their time, or do not come.
fn slow() -> TestServer {
    TestServer::start(Config::default(), || {
        Router::new()
            .route("/slow/Slowly", stream(Method::Post, slowly))
            .route("/slow/Pondering", stream(Method::Post, pondering))
            .route("/slow/Never", stream(Method::Post, never))
    })
}

async fn channel(server: &TestServer, limit: Duration) -> Channel {
    Channel::connect(&format!("http://{}", server.addr))
        .await
        .unwrap()
        .with_metadata(LIMIT, &limit.as_millis().to_string())
        .unwrap()
        .with_read_timeout(limit)
}

/// `wait` must end because of silence, and not before `limit`.
async fn falls_silent<T>(limit: Duration, wait: impl Future<Output = Result<T, Status>>) {
    let start = Instant::now();
    let Err(status) = timeout(PATIENCE, wait).await.expect("an end in time") else {
        panic!("there is nothing to hear");
    };
    assert_eq!(status.code(), Code::DeadlineExceeded, "{status}");
    assert_eq!(status.message(), format!("nothing arrived for {limit:?}"));
    assert!(start.elapsed() >= limit, "too early");
}

#[test]
fn a_slow_answer_is_not_silent() {
    let server = slow();
    with_limit(|limit| {
        run(async {
            let channel = channel(&server, limit).await;
            let mut call = channel.call::<Text, Text>("/slow/Slowly").await.unwrap();
            let slow = call.message().await.map_err(|status| status.to_string())?;
            assert_eq!(slow.unwrap().text.len(), LEN);
            falls_silent(limit, call.message()).await;
            Ok(())
        })
    });
    server.stop();
}

#[test]
fn a_server_that_never_answers_is_given_up() {
    let limit = Duration::from_millis(50);
    let server = slow();
    run(async {
        let channel = channel(&server, limit).await;
        let mut call = channel.call::<Text, Text>("/slow/Never").await.unwrap();
        falls_silent(limit, call.headers()).await;
        let request = message();
        let one = channel.unary::<Text, Text>("/slow/Never", &request);
        falls_silent(limit, one).await;
    });
    server.stop();
}

/// The deadline of a call holds for its headers as for everything else.
#[test]
fn headers_have_to_come_before_the_deadline() {
    let server = slow();
    run(async {
        let url = format!("http://{}", server.addr);
        let channel = Channel::connect(&url).await.unwrap();
        let channel = channel.with_timeout(Duration::from_millis(50));
        let mut call = channel.call::<Text, Text>("/slow/Never").await.unwrap();
        let headers = timeout(PATIENCE, call.headers()).await;
        let status = headers.expect("an end in time").unwrap_err();
        assert_eq!(status.code(), Code::DeadlineExceeded, "{status}");
    });
    server.stop();
}

/// All the time spent waiting counts, also that of waits that were given up
/// for something else, however short each of them was.
#[test]
fn waits_add_up() {
    let limit = Duration::from_millis(100);
    let server = slow();
    run(async {
        let channel = channel(&server, limit).await;
        let mut call = channel.call::<Text, Text>("/slow/Never").await.unwrap();
        falls_silent(limit, async {
            loop {
                if let Ok(end) = timeout(limit / 50, call.message()).await {
                    return end;
                }
            }
        })
        .await;
    });
    server.stop();
}

/// The time in which nobody waits does not count: the server may not have
/// been asked anything yet.
#[test]
fn only_waiting_counts() {
    let server = slow();
    with_limit(|limit| {
        run(async {
            let channel = channel(&server, limit).await;
            let mut call = channel.call("/slow/Pondering").await.unwrap();
            let early = timeout(limit / 5, call.message()).await;
            assert!(early.is_err(), "an answer to nothing");
            sleep(2 * limit).await;
            call.send(&message()).await.unwrap();
            let answer: Option<Text> = call.message().await.map_err(|status| status.to_string())?;
            assert_eq!(answer.unwrap().text.len(), LEN);
            Ok(())
        })
    });
    server.stop();
}

/// No limit is so long that time would run over.
#[test]
fn a_limit_may_be_as_long_as_one_likes() {
    let server = lengths(Duration::MAX, Some(Duration::MAX));
    run(async {
        let url = format!("http://{}", server.addr);
        let channel = Channel::connect(&url).await.unwrap();
        let channel = channel
            .with_timeout(Duration::MAX)
            .with_read_timeout(Duration::MAX);
        let answer: Text = channel
            .unary("/test.Lengths/One", &message())
            .await
            .unwrap();
        assert_eq!(answer.text, format!("got {LEN} bytes"));
        let mut call = channel.call("/test.Lengths/Limited").await.unwrap();
        call.send(&message()).await.unwrap();
        let answer: Text = call.message().await.unwrap().unwrap();
        assert_eq!(answer.text, format!("got {LEN} bytes"));
    });
    server.stop();
}
