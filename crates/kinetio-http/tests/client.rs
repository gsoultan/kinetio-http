//! The HTTP/1.1 client against kinetio-http's own server, Go's net/http, and
//! a scripted server for the responses a good server never sends.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{fixture, TestServer};
use kinetio_http::client::{Client, ClientError};
use kinetio_http::layer::Compression;
use kinetio_http::routing::{get, post, stream};
use kinetio_http::stream::{BodyReader, ResponseWriter};
#[cfg(feature = "tls")]
use kinetio_http::tls::ClientConfig;
use kinetio_http::{Config, Method, Request, Response, Router, ServiceExt, StatusCode};

/// Run `future` on a fresh single-core runtime.
fn run<F: Future>(future: F) -> F::Output {
    kinetio::Runtime::new().unwrap().block_on(future)
}

/// Trust the test certificate authority that issued `chain.pem`.
#[cfg(feature = "tls")]
fn trusted() -> ClientConfig {
    ClientConfig::with_roots_pem(&std::fs::read_to_string(fixture("ca.pem")).unwrap()).unwrap()
}

/// Serve `app` over TLS with a certificate issued by the test authority.
#[cfg(feature = "tls")]
fn start_tls() -> TestServer {
    let chain = std::fs::read_to_string(fixture("chain.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    let tls = kinetio_http::tls::ServerConfig::from_pem(&chain, &key)
        .unwrap()
        .alpn(&[b"http/1.1"])
        .unwrap();
    TestServer::start_with(Config::default(), std::sync::Arc::new(tls), app)
}

fn app() -> Router {
    async fn ticks(_: Request<'_>, _: BodyReader, mut response: ResponseWriter) {
        for i in 0..20 {
            if response
                .write(format!("tick {i}\n").as_bytes())
                .await
                .is_err()
            {
                return;
            }
        }
    }
    Router::new()
        .route(
            "/peer",
            get(async |req: Request<'_>| {
                req.peer().map(|p| p.port().to_string()).unwrap_or_default()
            }),
        )
        .route(
            "/echo",
            post(async |req: Request<'_>| {
                Response::text(req.body().to_ascii_uppercase())
                    .header("x-method", req.method().as_str())
            })
            .put(async |req: Request<'_>| format!("put {}", req.body().len())),
        )
        .route(
            "/missing-type",
            get(async |_: Request<'_>| Response::new(StatusCode::NO_CONTENT)),
        )
        .route("/ticks", stream(Method::Get, ticks))
        .route(
            "/page",
            get(async |_: Request<'_>| {
                Response::text("a fairly repetitive page ".repeat(400))
                    .header("content-type", "text/html")
            }),
        )
}

#[test]
fn talks_to_tachyon_and_reuses_connections() {
    let server = TestServer::start(Config::default(), || app().layer(Compression::new()));
    let base = format!("http://{}", server.addr);
    run(async {
        let client = Client::new();
        let first = client.get(&format!("{base}/peer")).send().await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let port = first.text().unwrap().to_owned();
        assert_eq!(client.idle_connections(), 1);
        // The same connection, as the server sees the same client port.
        for _ in 0..5 {
            let again = client.get(&format!("{base}/peer")).send().await.unwrap();
            assert_eq!(again.text().unwrap(), port);
        }

        let echoed = client
            .post(&format!("{base}/echo"))
            .header("content-type", "text/plain")
            .body("shout this")
            .send()
            .await
            .unwrap();
        assert_eq!(echoed.text(), Some("SHOUT THIS"));
        assert_eq!(echoed.header("x-method"), Some("POST"));
        let put = client
            .put(&format!("{base}/echo"))
            .body(vec![7; 100_000])
            .send()
            .await
            .unwrap();
        assert_eq!(put.text(), Some("put 100000"));
        let missing = client.get(&format!("{base}/nowhere")).send().await.unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let empty = client
            .get(&format!("{base}/missing-type"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            (empty.status(), empty.body()),
            (StatusCode::NO_CONTENT, &[][..])
        );
        let head = client
            .request(Method::Head, &format!("{base}/page"))
            .send()
            .await
            .unwrap();
        assert!(head.body().is_empty());
        assert_eq!(head.header("content-length"), Some("10000"));

        // A chunked, streamed response.
        let ticks = client.get(&format!("{base}/ticks")).send().await.unwrap();
        let expected: String = (0..20).map(|i| format!("tick {i}\n")).collect();
        assert_eq!(ticks.text(), Some(expected.as_str()));

        // Still one connection for all of it.
        let last = client.get(&format!("{base}/peer")).send().await.unwrap();
        assert_eq!(last.text().unwrap(), port);

        // gzip, when asked for.
        let plain = client.get(&format!("{base}/page")).send().await.unwrap();
        assert_eq!(plain.header("content-encoding"), None);
        let zipping = Client::builder().gzip(true).build();
        let page = zipping.get(&format!("{base}/page")).send().await.unwrap();
        assert_eq!(page.body(), plain.body());
        assert_eq!(page.header("content-encoding"), None);
        assert_eq!(page.header("vary"), Some("accept-encoding"));
    });
    server.stop();
}

#[test]
#[cfg(feature = "tls")]
fn tls_to_tachyon() {
    let server = start_tls();
    let port = server.addr.port();
    run(async {
        let client = Client::builder().tls(trusted()).build();
        for host in ["localhost", "127.0.0.1"] {
            let reply = client
                .post(&format!("https://{host}:{port}/echo"))
                .body("over tls")
                .send()
                .await
                .unwrap();
            assert_eq!(reply.text(), Some("OVER TLS"));
        }
        // One connection per host name, each kept.
        assert_eq!(client.idle_connections(), 2);

        // A certificate from a root the client does not trust.
        let strict = Client::builder()
            .tls(
                ClientConfig::with_roots_pem(
                    &std::fs::read_to_string(fixture("cert.pem")).unwrap(),
                )
                .unwrap(),
            )
            .build();
        let refused = strict
            .get(&format!("https://localhost:{port}/peer"))
            .send()
            .await;
        assert!(matches!(refused, Err(ClientError::Tls(_))), "{refused:?}");
        // Plain HTTP to the TLS port gets nothing usable back.
        let confused = client
            .get(&format!("http://localhost:{port}/peer"))
            .send()
            .await;
        assert!(confused.is_err());
    });
    server.stop();
}

#[test]
fn talks_to_go() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("skipped: go is not installed");
        return;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/client-go");
    let binary = Path::new(env!("CARGO_TARGET_TMPDIR")).join("client-go");
    let build = Command::new("go")
        .args(["build", "-o"])
        .arg(&binary)
        .arg(".")
        .current_dir(&source)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut child = Command::new(&binary)
        .arg(fixture("chain.pem"))
        .arg(fixture("pkcs8.pem"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (plain, secure) = line.trim().split_once(' ').unwrap();
    let secure_port = secure.rsplit(':').next().unwrap().to_owned();
    let plain = plain.to_owned();

    run(async {
        let client = Client::builder();
        #[cfg(feature = "tls")]
        let client = client.tls(trusted());
        let client = client.build();
        let mut servers = vec![format!("http://{plain}")];
        if cfg!(feature = "tls") {
            servers.push(format!("https://localhost:{secure_port}"));
        }
        // One connection to each, and one from the gzip client below.
        let connections = (servers.len() + 1).to_string();
        for base in servers {
            let hello = client
                .get(&format!("{base}/hello?x=1"))
                .send()
                .await
                .unwrap();
            assert_eq!(hello.text(), Some("hello GET x=1"));
            assert_eq!(hello.header("x-proto"), Some("HTTP/1.1"));
            let echo = client
                .post(&format!("{base}/echo"))
                .body("go go")
                .send()
                .await
                .unwrap();
            assert_eq!(
                (echo.text(), echo.header("x-length")),
                (Some("GO GO"), Some("5"))
            );
            let big = vec![b'q'; 3_000_000];
            let echo = client
                .post(&format!("{base}/echo"))
                .body(big)
                .send()
                .await
                .unwrap();
            assert_eq!(echo.body().len(), 3_000_000);
            let chunked = client.get(&format!("{base}/chunked")).send().await.unwrap();
            let expected: String = (0..50).map(|i| format!("piece {i}\n")).collect();
            assert_eq!(chunked.text(), Some(expected.as_str()));
            let plain = client.get(&format!("{base}/gzip")).send().await.unwrap();
            assert!(plain.text().unwrap().starts_with("plain "));
        }
        let zipping = Client::builder().gzip(true).build();
        let zipped = zipping
            .get(&format!("http://{plain}/gzip"))
            .send()
            .await
            .unwrap();
        assert_eq!(zipped.text(), Some("zipped ".repeat(1000).as_str()));
        // Every request above went over two connections, one per server.
        let count = client
            .get(&format!("http://{plain}/connections"))
            .send()
            .await
            .unwrap();
        assert_eq!(count.text(), Some(connections.as_str()));
    });
    drop(child.stdin.take());
    child.wait().unwrap();
}

/// A server that answers each connection with the scripted bytes, then
/// does what `after` says.
fn scripted(replies: Vec<(&'static [u8], bool)>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for (reply, close) in replies {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") && socket.read(&mut byte).unwrap_or(0) == 1 {
                request.push(byte[0]);
            }
            socket.write_all(reply).unwrap();
            if close {
                drop(socket);
            } else {
                // Keep it open, as a server that stopped answering would.
                std::thread::sleep(Duration::from_secs(3));
            }
        }
    });
    addr
}

#[test]
fn odd_and_broken_responses() {
    let cases: Vec<(&'static [u8], Result<&'static str, &'static str>)> = vec![
        // Interim responses are skipped.
        (
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nlink: </x>\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
            Ok("ok"),
        ),
        // A body that runs to the end of the connection.
        (b"HTTP/1.0 200 OK\r\n\r\nuntil the end", Ok("until the end")),
        // Chunks with an extension and a trailer.
        (
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nx-sum: 5\r\n\r\n",
            Ok("abcde"),
        ),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nshort", Err("io")),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n", Err("invalid")),
        (b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n", Err("invalid")),
        (b"SSH-2.0-OpenSSH\r\n\r\n", Err("invalid")),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 999999999\r\n\r\n", Err("large")),
        (b"", Err("io")),
    ];
    let addr = scripted(cases.iter().map(|(reply, _)| (*reply, true)).collect());
    run(async {
        let client = Client::builder().max_response_size(1 << 20).build();
        for (reply, expected) in &cases {
            let result = client.get(&format!("http://{addr}/")).send().await;
            let shown = String::from_utf8_lossy(reply);
            match (expected, result) {
                (Ok(body), Ok(response)) => assert_eq!(response.text(), Some(*body), "{shown}"),
                (Err("io"), Err(ClientError::Io(_))) => {}
                (Err("invalid"), Err(ClientError::InvalidResponse)) => {}
                (Err("large"), Err(ClientError::TooLarge)) => {}
                (expected, got) => panic!("{shown}: expected {expected:?}, got {got:?}"),
            }
        }
        assert_eq!(client.idle_connections(), 0);
    });
}

#[test]
fn stale_connections_are_retried_and_slow_servers_time_out() {
    // The first connection answers once and closes behind the client's
    // back; the second answers normally.
    let addr = scripted(vec![
        (b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nfirst", true),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nsecond", true),
    ]);
    run(async {
        let client = Client::new();
        let url = format!("http://{addr}/");
        assert_eq!(client.get(&url).send().await.unwrap().text(), Some("first"));
        assert_eq!(client.idle_connections(), 1);
        kinetio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            client.get(&url).send().await.unwrap().text(),
            Some("second")
        );
    });

    // A POST is not repeated: the server might have acted on it.
    let addr = scripted(vec![(
        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok",
        true,
    )]);
    run(async {
        let client = Client::new();
        let url = format!("http://{addr}/");
        client.get(&url).send().await.unwrap();
        kinetio::time::sleep(Duration::from_millis(50)).await;
        let posted = client.post(&url).body("once").send().await;
        assert!(matches!(posted, Err(ClientError::Io(_))), "{posted:?}");
    });

    // A server that never finishes its answer.
    let addr = scripted(vec![(
        b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\npart",
        false,
    )]);
    run(async {
        let client = Client::builder()
            .timeout(Duration::from_millis(300))
            .build();
        let started = std::time::Instant::now();
        let result = client.get(&format!("http://{addr}/")).send().await;
        assert!(matches!(result, Err(ClientError::TimedOut)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
    });
}

#[test]
fn requests_that_cannot_be_sent() {
    run(async {
        let client = Client::new();
        for url in ["ftp://x/", "http://user@x/", "not a url", "http://x/a b"] {
            let result = client.get(url).send().await;
            assert!(
                matches!(result, Err(ClientError::InvalidRequest(_))),
                "{url}"
            );
        }
        let bad_header = client
            .get("http://127.0.0.1:1/")
            .header("x", "a\r\nb")
            .send()
            .await;
        assert!(matches!(bad_header, Err(ClientError::InvalidRequest(_))));
        // Nothing listens on port 1.
        let refused = client.get("http://127.0.0.1:1/").send().await;
        assert!(
            matches!(refused, Err(ClientError::Connect(_))),
            "{refused:?}"
        );
        // A name with several addresses falls back from those that
        // refuse to one that answers: where `localhost` resolves to `::1`
        // first, as on GitHub's runners, the IPv4 server is still found.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nv4")
                .unwrap();
        });
        let answered = client
            .get(&format!("http://localhost:{port}/"))
            .send()
            .await;
        assert_eq!(answered.unwrap().text(), Some("v4"));
        let unknown = client.get("http://no-such-host.invalid/").send().await;
        assert!(
            matches!(unknown, Err(ClientError::Resolve(_))),
            "{unknown:?}"
        );
    });
}

/// Without TLS compiled in, `https` fails with an error that says so, and
/// nothing is sent.
#[cfg(not(feature = "tls"))]
#[test]
fn https_needs_the_tls_feature() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    run(async {
        let http1 = Client::new().get(&url).send().await.err();
        let http2 = kinetio_http::client::Http2Client::connect(&url, None)
            .await
            .err();
        for error in [http1, http2] {
            let Some(ClientError::Tls(error)) = error else {
                panic!("{error:?}");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
            assert!(error.to_string().contains("`tls` feature"), "{error}");
        }
    });
    let nobody = listener.accept().map(drop).unwrap_err();
    assert_eq!(nobody.kind(), std::io::ErrorKind::WouldBlock);
}

/// An HTTP/2 request can name the host it is for, as a reverse proxy
/// passes on its own client's, and still go to the server connected to.
#[test]
fn http2_request_names_its_authority() {
    let server = TestServer::start(Config::default(), || {
        Router::new().route(
            "/host",
            get(async |req: Request<'_>| {
                Response::text(req.header("host").unwrap_or("none").to_owned())
            }),
        )
    });
    let url = format!("http://{}", server.addr);
    let addr = server.addr.to_string();
    run(async move {
        let client = kinetio_http::client::Http2Client::connect(&url, None)
            .await
            .unwrap();
        let headers = kinetio_http::HeaderList::new();
        for (authority, want) in [
            (Some("mimir.example:8443"), "mimir.example:8443"),
            (None, addr.as_str()),
        ] {
            let stream = match authority {
                Some(authority) => {
                    client
                        .request_to("GET", authority, "/host", &headers, true)
                        .await
                }
                None => client.request("GET", "/host", &headers, true).await,
            }
            .unwrap();
            let (status, _) = stream.response().await.unwrap();
            assert_eq!(status, StatusCode::OK);
            let mut body = Vec::new();
            while stream.read(&mut body).await.unwrap() > 0 {}
            assert_eq!(String::from_utf8(body).unwrap(), want);
        }
        for bad in ["", "evil.example\r\nx-injected: 1", "a b"] {
            let refused = client.request_to("GET", bad, "/host", &headers, true).await;
            assert!(
                matches!(refused, Err(ClientError::InvalidRequest(_))),
                "{bad:?}: {refused:?}"
            );
        }
    });
    server.stop();
}

/// The request body of an HTTP/2 stream can be written while its response
/// is read, from another task: an echo of more than the flow-control
/// windows hold finishes only if both go at once.
#[test]
fn http2_stream_writes_while_it_reads() {
    let server = TestServer::start(Config::default(), || {
        Router::new().route(
            "/echo",
            stream(
                Method::Post,
                async |_: Request<'_>, mut body: BodyReader, mut response: ResponseWriter| {
                    let mut piece = Vec::new();
                    while let Ok(1..) = body.read(&mut piece).await {
                        if response.write_vec(&mut piece).await.is_err() {
                            return;
                        }
                    }
                    response.finish(None);
                },
            ),
        )
    });
    let url = format!("http://{}", server.addr);
    run(async move {
        let client = kinetio_http::client::Http2Client::connect(&url, None)
            .await
            .unwrap();
        let headers = kinetio_http::HeaderList::new();
        let stream = std::rc::Rc::new(
            client
                .request("POST", "/echo", &headers, false)
                .await
                .unwrap(),
        );
        const TOTAL: usize = 8 << 20;
        let writer = {
            let stream = stream.clone();
            kinetio::spawn(async move {
                let piece = vec![7u8; 64 * 1024];
                for _ in 0..TOTAL / piece.len() {
                    stream.write(&piece).await.unwrap();
                }
                stream.finish();
            })
        };
        let (status, _) = stream.response().await.unwrap();
        assert_eq!(status, StatusCode::OK);
        let (mut total, mut piece) = (0, Vec::new());
        loop {
            piece.clear();
            let n = stream.read(&mut piece).await.unwrap();
            if n == 0 {
                break;
            }
            assert!(piece.iter().all(|&b| b == 7));
            total += n;
        }
        writer.await.unwrap();
        assert_eq!(total, TOTAL);
    });
    server.stop();
}

/// An answer that has come in full can be read in full, also when the server
/// has asked for no more of the request since, and when the connection has
/// gone.
#[test]
fn http2_answer_outlives_its_stream() {
    const LEN: usize = 200_000;
    let mut config = Config::default();
    config.shutdown_grace = Duration::from_millis(10);
    let server = TestServer::start(config, || {
        Router::new()
            .route(
                "/early",
                stream(
                    Method::Post,
                    async |_: Request<'_>, _: BodyReader, mut response: ResponseWriter| {
                        response.write(&[b'x'; LEN]).await.unwrap();
                        response.finish(None);
                    },
                ),
            )
            .route(
                "/never",
                get(async |_: Request<'_>| std::future::pending::<Response>().await),
            )
    });
    let url = format!("http://{}", server.addr);
    run(async move {
        let client = kinetio_http::client::Http2Client::connect(&url, None)
            .await
            .unwrap();
        let headers = kinetio_http::HeaderList::new();
        let early = client.request("POST", "/early", &headers, false);
        let early = early.await.unwrap();
        let unanswered = client.request("GET", "/never", &headers, true);
        let unanswered = unanswered.await.unwrap();
        assert_eq!(early.response().await.unwrap().0, StatusCode::OK);
        // That it wants no more is the last thing the server says.
        let start = std::time::Instant::now();
        while early.write(b"more").await.is_ok() {
            assert!(start.elapsed() < Duration::from_secs(10));
            kinetio::time::sleep(Duration::from_millis(1)).await;
        }
        server.stop();
        assert!(unanswered.response().await.is_err());

        let mut body = Vec::new();
        while early.read(&mut body).await.unwrap() > 0 {}
        assert_eq!(body.len(), LEN);
    });
}
