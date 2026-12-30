//! gRPC end to end against grpc-go, an independent implementation: it
//! calls a kinetio-http server, and kinetio-http's client calls it, over real
//! sockets. The grpc-go parts are skipped where Go is not installed.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use common::TestServer;
use kinetio_http::grpc::{Call, Channel, Code, GrpcService, Health, Routes, Status};
use kinetio_http::protobuf::Message;
use kinetio_http::routing::get;
use kinetio_http::{Config, Request, Router};

// The well-known wrapper types, which grpc-go ships generated code for.
#[derive(Message, Default, Debug, PartialEq)]
pub struct StringValue {
    #[proto(1)]
    value: String,
}

#[derive(Message, Default, Debug, PartialEq)]
pub struct Int32Value {
    #[proto(1)]
    value: i32,
}

#[derive(Message, Default, Debug, PartialEq)]
pub struct Int64Value {
    #[proto(1)]
    value: i64,
}

static CANCELLED: AtomicBool = AtomicBool::new(false);

/// Records that the handler holding it was dropped before finishing.
struct OnDrop;

impl Drop for OnDrop {
    fn drop(&mut self) {
        CANCELLED.store(true, Ordering::SeqCst);
    }
}

struct Echo {
    health: Health,
}

impl Echo {
    async fn say(&self, token: Option<&str>, request: StringValue) -> Result<StringValue, Status> {
        let value = match request.value.as_str() {
            "fail" => return Err(Status::not_found("no such thing: \u{fc}n\u{ef} 100%")),
            "meta" => token.unwrap_or("none").to_owned(),
            "slow" => {
                let guard = OnDrop;
                kinetio_http::time::sleep(Duration::from_secs(20)).await;
                std::mem::forget(guard);
                "late".to_owned()
            }
            "was-cancelled" => CANCELLED.load(Ordering::SeqCst).to_string(),
            "db-up" => {
                self.health.set_serving("db", true);
                "ok".to_owned()
            }
            "db-down" => {
                self.health.set_serving("db", false);
                "ok".to_owned()
            }
            name => format!("hello {name}"),
        };
        Ok(StringValue { value })
    }
}

impl GrpcService for Echo {
    const NAME: &'static str = "tachyon.test.Echo";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Say" => {
                let token = call.request().header("x-token");
                call.unary(async |request| self.say(token, request).await)
                    .await
            }
            "Count" => {
                call.server_streaming(async |request: Int32Value, sink| {
                    if request.value < 0 {
                        sink.send(&Int32Value { value: 0 }).await?;
                        return Err(Status::new(Code::OutOfRange, "negative count"));
                    }
                    for value in 1..=request.value {
                        sink.send(&Int32Value { value }).await?;
                    }
                    Ok(())
                })
                .await
            }
            "Sum" => {
                call.client_streaming(async |requests| {
                    let mut value = 0;
                    while let Some(Int64Value { value: n }) = requests.message().await? {
                        value += n;
                    }
                    Ok(Int64Value { value })
                })
                .await
            }
            "Chat" => {
                call.bidi(async |requests, sink| {
                    while let Some(StringValue { value }) = requests.message().await? {
                        let value = format!("echo {value}");
                        sink.send(&StringValue { value }).await?;
                    }
                    Ok(())
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

fn app() -> impl kinetio_http::Service {
    let health = Health::new();
    Routes::new()
        .send_gzip(true)
        .grpc_web_cors("*")
        .add_service(health.clone())
        .add_service(Echo { health })
        .fallback(Router::new().route("/", get(async |_: Request<'_>| "plain http")))
}

#[test]
fn plain_http_shares_the_port() {
    let server = TestServer::start(Config::default(), app);
    let reply = server
        .connect()
        .request(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body, b"plain http");
    server.stop();
}

/// Build the Go client, or explain why the test is skipped.
fn go_client() -> Option<PathBuf> {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return None;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/grpc-go");
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("grpc-go-client");
    // Tests run in parallel; build once.
    static BUILD: Mutex<()> = Mutex::new(());
    let _guard = BUILD.lock().unwrap_or_else(PoisonError::into_inner);
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&client)
        .arg(".")
        .current_dir(&source)
        .output()
        .unwrap();
    if !build.status.success() {
        // Without network access the Go modules cannot be fetched.
        eprintln!(
            "skipped: could not build the Go client: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        return None;
    }
    Some(client)
}

fn run_go_client(client: &Path, args: &[&str]) {
    let run = Command::new(client)
        .args(args)
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "grpc-go client failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn grpc_go_interop() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start(Config::default(), app);
    run_go_client(&client, &[&server.addr.to_string()]);
    server.stop();
}

/// The same calls over TLS 1.3, with HTTP/2 chosen by ALPN.
#[test]
#[cfg(feature = "tls")]
fn grpc_go_interop_over_tls() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start_tls(Config::default(), app);
    run_go_client(
        &client,
        &[
            &format!("localhost:{}", server.addr.port()),
            common::fixture("cert.pem").to_str().unwrap(),
        ],
    );
    server.stop();
}

// ----- kinetio-http's own client -------------------------------------------

/// Which server the client is talking to; their answers differ a little.
#[derive(Clone, Copy, PartialEq)]
enum Peer {
    Tachyon,
    GrpcGo,
}

/// Every call shape, the error paths and compression, through `channel`.
async fn exercise(channel: Channel, peer: Peer) {
    let say = async |channel: &Channel, text: &str| {
        channel
            .unary::<_, StringValue>(
                "/tachyon.test.Echo/Say",
                &StringValue {
                    value: text.to_owned(),
                },
            )
            .await
            .map(|reply| reply.value)
    };

    assert_eq!(say(&channel, "world").await.unwrap(), "hello world");

    let failed = say(&channel, "fail").await.unwrap_err();
    assert_eq!(failed.code(), Code::NotFound);
    assert_eq!(failed.message(), "no such thing: \u{fc}n\u{ef} 100%");

    let with_token = channel.clone().with_metadata("x-token", "s3cret").unwrap();
    let token = say(&with_token, "meta").await.unwrap();
    assert_eq!(
        token,
        if peer == Peer::Tachyon {
            "s3cret"
        } else {
            "[s3cret]"
        }
    );

    let unknown = channel
        .unary::<_, StringValue>("/tachyon.test.Echo/Nope", &StringValue::default())
        .await
        .unwrap_err();
    assert_eq!(unknown.code(), Code::Unimplemented);

    // A megabyte each way, through flow control, plain and compressed.
    let big = "x".repeat(1 << 20);
    assert_eq!(say(&channel, &big).await.unwrap().len(), big.len() + 6);
    let gzip = channel.clone().send_gzip(true);
    assert_eq!(say(&gzip, "world").await.unwrap(), "hello world");
    assert_eq!(say(&gzip, &big).await.unwrap().len(), big.len() + 6);

    // Over the server's 4 MiB limit.
    let huge = "y".repeat(5 << 20);
    assert_eq!(
        say(&channel, &huge).await.unwrap_err().code(),
        Code::ResourceExhausted
    );

    // A deadline, enforced here and passed to the server.
    let hurried = channel.clone().with_timeout(Duration::from_millis(300));
    let started = std::time::Instant::now();
    assert_eq!(
        say(&hurried, "slow").await.unwrap_err().code(),
        Code::DeadlineExceeded
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    if peer == Peer::GrpcGo {
        assert_eq!(say(&hurried, "deadline").await.unwrap(), "true");
    }

    // Server streaming.
    let mut count = channel
        .server_streaming::<_, Int32Value>("/tachyon.test.Echo/Count", &Int32Value { value: 5 })
        .await
        .unwrap();
    for want in 1..=5 {
        assert_eq!(count.message().await.unwrap().unwrap().value, want);
    }
    assert_eq!(count.message().await.unwrap(), None);

    // A stream that ends with an error after a message.
    let mut count = channel
        .server_streaming::<_, Int32Value>("/tachyon.test.Echo/Count", &Int32Value { value: -1 })
        .await
        .unwrap();
    assert_eq!(count.message().await.unwrap().unwrap().value, 0);
    assert_eq!(count.message().await.unwrap_err().code(), Code::OutOfRange);

    // The server ends these before the requests have ended. That makes a send
    // fail, and what the server sent before is still there. (grpc-go takes no
    // second request for this method.)
    let values: &[i32] = if peer == Peer::Tachyon { &[3, -1] } else { &[] };
    for &value in values {
        let mut count = channel
            .call::<Int32Value, Int32Value>("/tachyon.test.Echo/Count")
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let failed = loop {
            if let Err(status) = count.send(&Int32Value { value }).await {
                break status;
            }
            assert!(started.elapsed() < Duration::from_secs(10));
            kinetio_http::time::sleep(Duration::from_millis(1)).await;
        };
        if value < 0 {
            assert_eq!(failed.code(), Code::OutOfRange);
            assert_eq!(count.message().await.unwrap().unwrap().value, 0);
            assert_eq!(count.message().await.unwrap_err().code(), Code::OutOfRange);
        } else {
            for want in 1..=value {
                assert_eq!(count.message().await.unwrap().unwrap().value, want);
            }
            assert_eq!(count.message().await.unwrap(), None);
        }
    }

    // Client streaming.
    let mut sum = channel
        .call::<Int64Value, Int64Value>("/tachyon.test.Echo/Sum")
        .await
        .unwrap();
    for value in 1..=100 {
        sum.send(&Int64Value { value }).await.unwrap();
    }
    assert_eq!(sum.response().await.unwrap().value, 5050);

    // Bidirectional, one message at a time each way.
    let mut chat = channel
        .call::<StringValue, StringValue>("/tachyon.test.Echo/Chat")
        .await
        .unwrap();
    for word in ["a", "b", "c"] {
        chat.send(&StringValue {
            value: word.to_owned(),
        })
        .await
        .unwrap();
        assert_eq!(
            chat.message().await.unwrap().unwrap().value,
            format!("echo {word}")
        );
    }
    chat.close_send();
    assert_eq!(chat.message().await.unwrap(), None);

    // A call dropped halfway is cancelled without harming the others.
    let mut abandoned = channel
        .call::<StringValue, StringValue>("/tachyon.test.Echo/Chat")
        .await
        .unwrap();
    abandoned
        .send(&StringValue {
            value: "bye".to_owned(),
        })
        .await
        .unwrap();
    drop(abandoned);

    // Many calls at once on one connection.
    let tasks: Vec<_> = (0..200)
        .map(|i| {
            let channel = channel.clone();
            kinetio::spawn(async move {
                let name = format!("n{i}");
                let reply = channel
                    .unary::<_, StringValue>(
                        "/tachyon.test.Echo/Say",
                        &StringValue {
                            value: name.clone(),
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(reply.value, format!("hello {name}"));
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }

    assert_eq!(say(&channel, "again").await.unwrap(), "hello again");
}

fn run_client(url: String, tls: Option<kinetio_http::tls::ClientConfig>, peer: Peer) {
    kinetio::Runtime::new().unwrap().block_on(async move {
        let channel = match tls {
            None => Channel::connect(&url).await.unwrap(),
            #[cfg(feature = "tls")]
            Some(tls) => Channel::connect_tls(&url, tls).await.unwrap(),
            #[cfg(not(feature = "tls"))]
            Some(_) => unreachable!("a configuration cannot be made without TLS"),
        };
        exercise(channel, peer).await;
    });
}

/// Trust the test certificate authority that issued `chain.pem`.
#[cfg(feature = "tls")]
fn test_roots() -> kinetio_http::tls::ClientConfig {
    let pem = std::fs::read_to_string(common::fixture("ca.pem")).unwrap();
    kinetio_http::tls::ClientConfig::with_roots_pem(&pem).unwrap()
}

#[test]
fn client_calls_tachyon() {
    let server = TestServer::start(Config::default(), app);
    run_client(format!("http://{}", server.addr), None, Peer::Tachyon);
    server.stop();
}

#[test]
#[cfg(feature = "tls")]
fn client_calls_tachyon_over_tls() {
    let chain = std::fs::read_to_string(common::fixture("chain.pem")).unwrap();
    let key = std::fs::read_to_string(common::fixture("pkcs8.pem")).unwrap();
    let tls = kinetio_http::tls::ServerConfig::from_pem(&chain, &key)
        .unwrap()
        .alpn(&[b"h2"])
        .unwrap();
    let server = TestServer::start_with(Config::default(), std::sync::Arc::new(tls), app);
    run_client(
        format!("https://localhost:{}", server.addr.port()),
        Some(test_roots()),
        Peer::Tachyon,
    );
    server.stop();
}

/// A grpc-go server, killed when dropped.
struct GoServer(std::process::Child);

impl Drop for GoServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn go_server(args: &[&str]) -> Option<(GoServer, String)> {
    use std::io::BufRead;
    let program = go_client()?;
    let mut child = Command::new(program)
        .arg("serve")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let server = GoServer(child);
    let mut line = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut line)
        .unwrap();
    Some((server, line.trim().to_owned()))
}

#[test]
fn client_calls_grpc_go() {
    let Some((_server, addr)) = go_server(&[]) else {
        return;
    };
    run_client(format!("http://{addr}"), None, Peer::GrpcGo);
}

#[test]
#[cfg(feature = "tls")]
fn client_calls_grpc_go_over_tls() {
    let cert = common::fixture("chain.pem");
    let key = common::fixture("pkcs8.pem");
    let Some((_server, addr)) = go_server(&[cert.to_str().unwrap(), key.to_str().unwrap()]) else {
        return;
    };
    let port = addr.rsplit(':').next().unwrap();
    run_client(
        format!("https://localhost:{port}"),
        Some(test_roots()),
        Peer::GrpcGo,
    );
}

/// A server that is gone: the call fails as UNAVAILABLE, and the channel
/// connects again once there is a server.
#[test]
fn client_reconnects() {
    kinetio::Runtime::new().unwrap().block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let channel = Channel::lazy(&format!("http://{addr}"), None);
        let error = channel
            .unary::<_, StringValue>("/tachyon.test.Echo/Say", &StringValue::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
    });
    let server = TestServer::start(Config::default(), app);
    let url = format!("http://{}", server.addr);
    kinetio::Runtime::new().unwrap().block_on(async move {
        let channel = Channel::connect(&url).await.unwrap();
        let call = async |channel: &Channel| {
            channel
                .unary::<_, StringValue>(
                    "/tachyon.test.Echo/Say",
                    &StringValue {
                        value: "x".to_owned(),
                    },
                )
                .await
        };
        assert_eq!(call(&channel).await.unwrap().value, "hello x");
    });
    server.stop();
}

/// A request whose lists are short to send but would take more memory than
/// the service allows is refused, in both formats.
#[test]
fn a_request_with_too_many_items_is_refused() {
    use kinetio_http::client::Client;

    #[derive(Message, Default)]
    struct Names {
        #[proto(1)]
        names: Vec<StringValue>,
    }
    struct Lists;
    impl GrpcService for Lists {
        const NAME: &'static str = "tachyon.test.Lists";

        async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
            call.unary(async |request: Names| {
                Ok(Int32Value {
                    value: request.names.len() as i32,
                })
            })
            .await
        }
    }

    let server = TestServer::start(Config::default(), || {
        Routes::new()
            .max_message_memory(10 * size_of::<StringValue>())
            .add_service(Lists)
    });
    let base = format!("http://{}", server.addr);
    kinetio::Runtime::new().unwrap().block_on(async move {
        const PATH: &str = "/tachyon.test.Lists/Count";
        let channel = Channel::connect(&base).await.unwrap();
        let count = async |n: usize| {
            let names = (0..n).map(|_| StringValue::default()).collect();
            channel.unary::<_, Int32Value>(PATH, &Names { names }).await
        };
        assert_eq!(count(10).await.unwrap().value, 10);
        let refused = count(11).await.unwrap_err();
        assert_eq!(refused.code(), Code::ResourceExhausted);
        assert_eq!(
            refused.message(),
            "the lists in the request take too much memory; send fewer items at a time"
        );

        let client = Client::new();
        for (n, status, answer) in [
            (10, 200, "{\"value\":10}"),
            (11, 429, "\"resource_exhausted\""),
        ] {
            let response = client
                .post(&format!("{base}{PATH}"))
                .header("content-type", "application/json")
                .body(format!("{{\"names\":[{}]}}", vec!["{}"; n].join(",")).into_bytes())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status);
            let body = String::from_utf8_lossy(response.body());
            assert!(body.contains(answer), "{body}");
        }
    });
    server.stop();
}

// ----- gRPC-Web -------------------------------------------------------

/// connect-go's gRPC-Web client calls kinetio-http over HTTP/1.1.
#[test]
fn grpc_web_interop() {
    let Some(client) = go_client() else {
        return;
    };
    let server = TestServer::start(Config::default(), app);
    run_go_client(&client, &["web", &format!("http://{}", server.addr)]);
    server.stop();
}

/// The text form, CORS, and plain gRPC refused over HTTP/1.1, checked
/// byte by byte with kinetio-http's HTTP/1.1 client.
#[test]
fn grpc_web_text_and_cors() {
    use kinetio_http::client::Client;

    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= chunk.len() {
                    char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize])
                } else {
                    '='
                });
            }
        }
        out
    }
    fn unbase64(text: &[u8]) -> Vec<u8> {
        let value = |c: u8| match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        let mut out = Vec::new();
        for group in text.chunks(4) {
            let n = group
                .iter()
                .take_while(|&&c| c != b'=')
                .enumerate()
                .fold(0u32, |n, (i, &c)| n | u32::from(value(c)) << (18 - 6 * i));
            let len = group.iter().filter(|&&c| c != b'=').count() - 1;
            out.extend_from_slice(&n.to_be_bytes()[1..=len]);
        }
        out
    }
    fn framed(message: &impl Message) -> Vec<u8> {
        let mut body = vec![0; 5];
        message.encode(&mut body);
        let len = (body.len() - 5) as u32;
        body[1..5].copy_from_slice(&len.to_be_bytes());
        body
    }

    let server = TestServer::start(Config::default(), app);
    let base = format!("http://{}", server.addr);
    kinetio::Runtime::new().unwrap().block_on(async move {
        let client = Client::new();

        // Two requests in one base64 body, padded separately; three
        // responses and the trailer frame come back.
        let mut body = base64(&framed(&Int32Value { value: 2 }));
        body.push_str(&base64(&[]));
        let response = client
            .post(&format!("{base}/tachyon.test.Echo/Count"))
            .header("content-type", "application/grpc-web-text")
            .header("origin", "https://page.example")
            .body(body.into_bytes())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            response.header("content-type"),
            Some("application/grpc-web-text+proto")
        );
        assert_eq!(response.header("access-control-allow-origin"), Some("*"));
        let bytes = unbase64(response.body());
        let mut frames = Vec::new();
        let mut rest = &bytes[..];
        while rest.len() >= 5 {
            let len = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            frames.push((rest[0], rest[5..5 + len].to_vec()));
            rest = &rest[5 + len..];
        }
        assert!(rest.is_empty());
        assert_eq!(frames.len(), 3);
        for (i, (flag, payload)) in frames[..2].iter().enumerate() {
            assert_eq!(*flag, 0);
            assert_eq!(
                Int32Value::decode(payload).unwrap(),
                Int32Value {
                    value: i as i32 + 1
                }
            );
        }
        assert_eq!(frames[2], (0x80, b"grpc-status:0\r\n".to_vec()));

        // An error before any message: the status is in the headers.
        let response = client
            .post(&format!("{base}/tachyon.test.Echo/Say"))
            .header("content-type", "application/grpc-web+proto")
            .body(framed(&StringValue {
                value: "fail".to_owned(),
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.header("grpc-status"), Some("5"));
        assert!(response.body().is_empty());

        // The browser's preflight.
        let response = client
            .request(
                kinetio_http::Method::Options,
                &format!("{base}/tachyon.test.Echo/Say"),
            )
            .header("origin", "https://page.example")
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type,x-grpc-web")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 204);
        assert_eq!(response.header("access-control-allow-origin"), Some("*"));
        assert!(response
            .header("access-control-allow-headers")
            .unwrap()
            .contains("x-grpc-web"));

        // Plain gRPC needs HTTP/2.
        let response = client
            .post(&format!("{base}/tachyon.test.Echo/Say"))
            .header("content-type", "application/grpc")
            .body(framed(&StringValue::default()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 505);
    });
    server.stop();
}

/// Takes messages of up to ten bytes, and of more if the headers say so.
struct Narrow;

impl GrpcService for Narrow {
    const NAME: &'static str = "test.Narrow";

    async fn call(&self, _: &str, call: Call<'_>) -> Result<(), Status> {
        let known = call.metadata().get("x-token").is_some();
        let call = call.max_message_size(if known { usize::MAX } else { 10 });
        call.unary(async |request: StringValue| Ok(request)).await
    }
}

/// A service reads no more of a message than it allows the caller, and
/// `Routes` stays the limit for all.
#[test]
fn a_service_can_narrow_what_it_reads() {
    let server = TestServer::start(Config::default(), || {
        let routes = Routes::new().max_message_size(1000);
        routes.add_service(Narrow)
    });
    // Says that it has `length` bytes, and sends the first `sent` of them.
    let ask = |token: &str, length: usize, sent: usize| {
        let mut message = vec![10, 0];
        let text = length - 2 - usize::from(length > 129);
        if length > 129 {
            message[1] = (text % 128 + 128) as u8;
            message.push((text / 128) as u8);
        } else {
            message[1] = text as u8;
        }
        message.resize(length, b'x');
        let mut all = format!(
            "POST /test.Narrow/Say HTTP/1.1\r\nhost: t\r\ncontent-type: application/proto\r\n\
             connect-protocol-version: 1\r\n{token}content-length: {length}\r\n\r\n"
        )
        .into_bytes();
        all.extend_from_slice(&message[..sent]);
        let reply = server.connect().request(&all);
        assert!(reply.status != 200 || reply.body == message);
        reply.status
    };
    assert_eq!(ask("", 10, 10), 200);
    assert_eq!(ask("", 11, 11), 429);
    // The answer does not wait for the rest.
    assert_eq!(ask("", 900, 20), 429);
    assert_eq!(ask("x-token: a\r\n", 1000, 1000), 200);
    assert_eq!(ask("x-token: a\r\n", 1001, 1001), 429);
    server.stop();
}
