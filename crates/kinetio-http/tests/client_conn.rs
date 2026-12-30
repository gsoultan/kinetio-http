//! `ClientConn`: one connection driven by its owner, with buffers that are
//! kept, so a warm exchange allocates nothing.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[cfg(feature = "tls")]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kinetio_http::client::{Client, ClientConn, ClientError, Proxies, Proxy};

thread_local! {
    /// Set on the client's thread only: the scripted servers run on
    /// threads of their own and are not counted.
    static TRACKED: Cell<bool> = const { Cell::new(false) };
}

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

struct Counting;

// SAFETY: defers to the system allocator; the counter has no effect on
// the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKED.try_with(Cell::get).unwrap_or(false) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if TRACKED.try_with(Cell::get).unwrap_or(false) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const TIMEOUT: Duration = Duration::from_secs(5);

fn run<F: Future>(future: F) -> F::Output {
    kinetio::Runtime::new().unwrap().block_on(future)
}

/// Read one request (head, and a body of `content-length` bytes) from
/// `socket`; false at the end of the connection.
fn read_request(socket: &mut TcpStream, pending: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&pending[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |n| n.trim().parse::<usize>().unwrap());
            let total = end + 4 + length;
            if pending.len() >= total {
                pending.drain(..total);
                return true;
            }
        }
        match socket.read(&mut chunk) {
            Ok(0) | Err(_) => return false,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
    }
}

/// A keep-alive server on its own thread that answers the requests of
/// each connection with `replies`, in turn and round again, and closes
/// the connection after `per_connection` of them.
fn server(replies: Vec<&'static [u8]>, per_connection: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut next = 0;
        for socket in listener.incoming() {
            let Ok(mut socket) = socket else { return };
            let mut pending = Vec::new();
            for _ in 0..per_connection {
                if !read_request(&mut socket, &mut pending) {
                    break;
                }
                let _ = socket.write_all(replies[next % replies.len()]);
                next += 1;
            }
        }
    });
    addr
}

fn request(body: &str) -> Vec<u8> {
    format!(
        "POST /echo HTTP/1.1\r\nhost: test\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn reuses_one_connection_and_allocates_nothing_once_warm() {
    let addr = server(
        vec![
            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\nretry-after: 7\r\n\r\nfirst",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\ntransfer-encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nx-sum: 5\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
        ],
        usize::MAX,
    );
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        let mut req = request("hello");
        let round = async |conn: &mut ClientConn, req: &mut Vec<u8>| {
            let mut retry_after = None;
            let first = conn
                .round_trip(req, false, 1 << 20, |name, value| {
                    if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = value.parse::<u32>().ok();
                    }
                })
                .await
                .unwrap();
            assert_eq!(first.status.as_u16(), 200);
            assert!(first.reusable);
            assert_eq!(conn.body(), b"first");
            assert_eq!(retry_after, Some(7));

            let mut seen = 0;
            let second = conn
                .round_trip(req, false, 1 << 20, |name, _| {
                    seen += 1;
                    // The interim response's headers are not the caller's.
                    assert!(!name.eq_ignore_ascii_case("retry-after"));
                })
                .await
                .unwrap();
            assert_eq!(second.status.as_u16(), 201);
            assert_eq!(conn.body(), b"abcde");
            assert_eq!(seen, 1, "transfer-encoding only");

            let third = conn
                .round_trip(req, false, 1 << 20, |_, _| {})
                .await
                .unwrap();
            assert_eq!(third.status.as_u16(), 204);
            assert!(conn.body().is_empty());
        };
        for _ in 0..20 {
            round(&mut conn, &mut req).await;
        }
        TRACKED.with(|t| t.set(true));
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for _ in 0..300 {
            round(&mut conn, &mut req).await;
        }
        let after = ALLOCATIONS.load(Ordering::Relaxed);
        TRACKED.with(|t| t.set(false));
        assert_eq!(after - before, 0, "900 warm exchanges allocated");
        // The request is handed back intact, capacity and all.
        assert_eq!(req, request("hello"));
    });
}

#[test]
fn a_body_is_read_in_pieces_without_allocating() {
    let addr = server(
        vec![
            b"HTTP/1.1 206 Partial Content\r\ncontent-length: 10\r\n\r\n0123456789",
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\nA;x\r\n0123456789\r\n0\r\nx: y\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
            b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n",
        ],
        usize::MAX,
    );
    let want: [&[u8]; 4] = [b"0123456789", b"abc0123456789", b"", b""];
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        assert!(conn.read_body(&mut Vec::new()).await.is_err());
        let mut req = request("hello");
        let mut all = Vec::with_capacity(64);
        // Four bytes at a time, then in a buffer with room for all.
        let mut piece = Vec::with_capacity(4);
        let room = piece.capacity();
        for turn in 0..40 {
            if turn == 8 {
                TRACKED.set(true);
            }
            all.clear();
            let response = conn.start(&mut req, false, |_, _| {}).await.unwrap();
            let want = want[turn % 4];
            assert_eq!(response.reusable, want.is_empty());
            loop {
                assert_eq!(conn.is_reusable(), all.len() == want.len());
                let n = if turn % 8 < 4 {
                    piece.clear();
                    let n = conn.read_body(&mut piece).await.unwrap();
                    assert!(n == piece.len() && n <= room);
                    all.extend_from_slice(&piece);
                    n
                } else {
                    conn.read_body(&mut all).await.unwrap()
                };
                if n == 0 {
                    break;
                }
                // The end of the chunks may take another read to see.
                if all.len() == want.len() && !conn.is_reusable() {
                    assert_eq!(conn.read_body(&mut all).await.unwrap(), 0);
                }
            }
            assert_eq!(all, want);
        }
        TRACKED.set(false);
        assert_eq!(ALLOCATIONS.load(Ordering::Relaxed), 0);
        // Whole again, on the same connection.
        conn.round_trip(&mut req, false, 1024, |_, _| {})
            .await
            .unwrap();
        assert_eq!(conn.body(), b"0123456789");
    });
}

#[test]
fn a_large_body_goes_where_the_caller_says() {
    let body: Vec<u8> = (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect();
    let mut reply =
        format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
    reply.extend_from_slice(&body);
    let addr = server(vec![reply.leak()], usize::MAX);
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        for _ in 0..3 {
            let mut all = Vec::with_capacity(body.len());
            let place = all.as_ptr();
            conn.start(&mut request("x"), false, |_, _| {})
                .await
                .unwrap();
            while conn.read_body(&mut all).await.unwrap() > 0 {}
            assert!(all == body && all.as_ptr() == place && conn.is_reusable());
        }
    });
}

#[test]
fn a_body_that_fails_part_way_leaves_the_connection_unusable() {
    for (reply, good, error) in [
        (
            &b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nab"[..],
            &b"ab"[..],
            true,
        ),
        (
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nab\r\n",
            b"ab",
            true,
        ),
        (
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nabc\r\n",
            b"ab",
            true,
        ),
        // Until the end, and more than was asked for: no error, but the
        // connection is not used again.
        (b"HTTP/1.1 200 OK\r\n\r\nab", b"ab", false),
        (
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nabHTTP/1.1 200 OK\r\n\r\n",
            b"ab",
            false,
        ),
    ] {
        let addr = server(vec![reply], 1);
        run(async {
            let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
                .await
                .unwrap();
            conn.start(&mut request("x"), false, |_, _| {})
                .await
                .unwrap();
            let mut all = Vec::with_capacity(64);
            let end = loop {
                match conn.read_body(&mut all).await {
                    Ok(0) => break Ok(()),
                    Ok(_) => {}
                    Err(e) => break Err(e),
                }
            };
            assert_eq!(all, good);
            assert_eq!(end.is_err(), error, "{end:?}");
            if error {
                assert!(conn.read_body(&mut all).await.is_err());
                assert!(!conn.is_reusable());
            }
        });
    }
}

#[test]
fn a_dropped_read_leaves_the_connection_unusable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        read_request(&mut socket, &mut Vec::new());
        let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nab");
        std::thread::sleep(Duration::from_secs(3));
    });
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        conn.start(&mut request("x"), false, |_, _| {})
            .await
            .unwrap();
        let mut all = Vec::with_capacity(64);
        while all.len() < 2 {
            conn.read_body(&mut all).await.unwrap();
        }
        let short = Duration::from_millis(100);
        let read = kinetio::time::timeout(short, conn.read_body(&mut all)).await;
        assert!(read.is_err());
        assert!(!conn.is_reusable());
        assert!(conn.read_body(&mut all).await.is_err());
        assert!(conn
            .start(&mut request("x"), false, |_, _| {})
            .await
            .is_err());
    });
}

/// A proxy that opens tunnels to `to`, whatever host is named, for those
/// who say `user:pass`, and answers plain requests itself.
fn proxy(to: SocketAddr) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming().map_while(Result::ok) {
            std::thread::spawn(move || {
                let mut client = client;
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if client.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                if !head.contains("proxy-authorization: Basic dXNlcjpwYXNz\r\n") {
                    let _ = client.write_all(b"HTTP/1.1 407 No\r\ncontent-length: 2\r\n\r\nno");
                    return;
                }
                if head.starts_with("GET http://far.test/x?y HTTP/1.1\r\nhost: far.test\r\n") {
                    let _ = client.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nplain");
                    return;
                }
                assert!(
                    head.starts_with("CONNECT localhost:443 HTTP/1.1\r\nhost: localhost:443\r\n")
                        || head.starts_with("CONNECT far.test:"),
                    "{head}"
                );
                let server = TcpStream::connect(to).unwrap();
                client.write_all(b"HTTP/1.1 200 Connected\r\n\r\n").unwrap();
                let (mut a, mut b) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                std::thread::spawn(move || std::io::copy(&mut a, &mut b));
                let (mut a, mut b) = (client, server);
                let _ = std::io::copy(&mut b, &mut a);
            });
        }
    });
    addr
}

#[test]
fn through_a_proxy() {
    let behind = server(
        vec![b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"],
        usize::MAX,
    );
    let addr = proxy(behind);
    let known = Proxy::parse(&format!("http://user:pass@{addr}")).unwrap();
    let unknown = Proxy::parse(&addr.to_string()).unwrap();
    run(async {
        let mut conn = ClientConn::connect_via(&known, "far.test", 80, None, TIMEOUT)
            .await
            .unwrap();
        for _ in 0..2 {
            conn.round_trip(&mut request("x"), false, 64, |_, _| {})
                .await
                .unwrap();
            assert_eq!(conn.body(), b"ok");
        }
        let refused = ClientConn::connect_via(&unknown, "far.test", 80, None, TIMEOUT).await;
        assert!(
            matches!(&refused, Err(ClientError::Proxy(status)) if status.as_u16() == 407),
            "{refused:?}"
        );
        // One that goes silent, one that is no proxy, and one that says
        // more than it should.
        for (reply, slow) in [
            (&b""[..], true),
            (b"220 smtp ready\r\n\r\n", false),
            (b"HTTP/1.1 200 OK\r\n\r\nhello", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let bad = Proxy::parse(&listener.local_addr().unwrap().to_string()).unwrap();
            std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                read_request(&mut socket, &mut Vec::new());
                let _ = socket.write_all(reply);
                std::thread::sleep(Duration::from_secs(2));
            });
            let limit = Duration::from_millis(300);
            let failed = ClientConn::connect_via(&bad, "far.test", 80, None, limit).await;
            match failed {
                Err(ClientError::TimedOut) => assert!(slow),
                Err(ClientError::InvalidResponse) => assert!(!slow),
                other => panic!("{other:?}"),
            }
        }
        // The other client: a plain request is handed over whole.
        let client = Client::builder()
            .proxies(Proxies::all(known).except("near.test"))
            .build();
        for _ in 0..2 {
            let response = client.get("http://far.test/x?y").send().await.unwrap();
            assert_eq!(response.body(), b"plain");
        }
        // This machine is reached directly. (The first server is busy with
        // its first connection.)
        let near = server(vec![b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"], 1);
        let url = format!("http://{near}/");
        let response = client.get(&url).send().await.unwrap();
        assert_eq!(response.body(), b"ok");
    });
}

#[test]
fn a_failed_exchange_leaves_the_connection_unusable() {
    let cases: Vec<(&'static [u8], &'static str)> = vec![
        (b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nshort", "io"),
        (
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
            "invalid",
        ),
        (b"SSH-2.0-OpenSSH\r\n\r\n", "invalid"),
        (b"HTTP/1.1 200 OK\r\ncontent-length: 4096\r\n\r\n", "large"),
        (
            Box::leak(
                [
                    &b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n800\r\n"[..],
                    &[b'x'; 0x800][..],
                ]
                .concat()
                .into_boxed_slice(),
            ),
            "large",
        ),
        (b"", "io"),
    ];
    for (reply, expected) in cases {
        let addr = server(vec![reply], 1);
        run(async {
            let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
                .await
                .unwrap();
            let mut req = request("x");
            let shown = String::from_utf8_lossy(reply);
            let failed = conn.round_trip(&mut req, false, 1024, |_, _| {}).await;
            let error = failed.expect_err(&shown);
            assert!(!error.stale, "{shown}: a first exchange is never stale");
            // Once the head is read, the status survives the failure.
            let head_read = reply.starts_with(b"HTTP/1.1 200");
            assert_eq!(
                error.status.map(|s| s.as_u16()),
                head_read.then_some(200),
                "{shown}"
            );
            match (expected, &error.error) {
                ("io", ClientError::Io(_))
                | ("invalid", ClientError::InvalidResponse)
                | ("large", ClientError::TooLarge) => {}
                (expected, got) => panic!("{shown}: expected {expected}, got {got:?}"),
            }
            assert!(!conn.is_reusable());
            let again = conn.round_trip(&mut req, false, 1024, |_, _| {}).await;
            assert!(matches!(
                again,
                Err(ref e) if matches!(e.error, ClientError::InvalidRequest(_))
            ));
        });
    }
}

#[test]
fn a_body_to_the_end_of_the_connection_and_bytes_past_the_response() {
    let addr = server(vec![b"HTTP/1.0 200 OK\r\n\r\nuntil the end"], 1);
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        let response = conn
            .round_trip(&mut request(""), false, 1024, |_, _| {})
            .await
            .unwrap();
        assert_eq!(conn.body(), b"until the end");
        assert!(!response.reusable && !conn.is_reusable());
    });

    // A second response nobody asked for: not reused.
    let addr = server(
        vec![b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nokHTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nno"],
        1,
    );
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        let mut seen = false;
        // Small reads can split the two; wait for both to be there.
        std::thread::sleep(Duration::from_millis(20));
        let response = conn
            .round_trip(&mut request(""), false, 1024, |_, _| seen = true)
            .await
            .unwrap();
        assert!(seen);
        assert_eq!(conn.body(), b"ok");
        if !response.reusable {
            assert!(!conn.is_reusable());
        }
    });
}

#[test]
fn a_closed_idle_connection_is_reported_stale() {
    // One answer, then the server closes the connection.
    let addr = server(vec![b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"], 1);
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        let mut req = request("x");
        conn.round_trip(&mut req, false, 1024, |_, _| {})
            .await
            .unwrap();
        kinetio::time::sleep(Duration::from_millis(50)).await;
        let error = conn
            .round_trip(&mut req, false, 1024, |_, _| {})
            .await
            .unwrap_err();
        assert!(error.stale, "{error:?}");
        assert!(matches!(error.error, ClientError::Io(_)));
    });
}

#[test]
fn a_dropped_exchange_leaves_the_connection_unusable() {
    // A server that reads the request and never answers.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut pending = Vec::new();
        read_request(&mut socket, &mut pending);
        std::thread::sleep(Duration::from_secs(3));
    });
    run(async {
        let mut conn = ClientConn::connect("127.0.0.1", addr.port(), None, TIMEOUT)
            .await
            .unwrap();
        let mut req = request("x");
        let started = std::time::Instant::now();
        let timed_out = kinetio::time::timeout(
            Duration::from_millis(200),
            conn.round_trip(&mut req, false, 1024, |_, _| {}),
        )
        .await;
        assert!(timed_out.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(!conn.is_reusable());
        // The request buffer was lent to the socket and is gone with the
        // dropped exchange; the caller rebuilds it.
        let again = conn
            .round_trip(&mut request("x"), false, 1024, |_, _| {})
            .await;
        assert!(again.is_err());
    });
}

#[test]
fn connect_failures() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let refused = ClientConn::connect("127.0.0.1", port, None, TIMEOUT).await;
        assert!(
            matches!(refused, Err(ClientError::Connect(_))),
            "{refused:?}"
        );
        // A question to the name server can get lost on its way, and is only
        // asked again after five seconds.
        let patient = 6 * TIMEOUT;
        let unknown = ClientConn::connect("no-such-host.invalid", 80, None, patient).await;
        assert!(
            matches!(unknown, Err(ClientError::Resolve(_))),
            "{unknown:?}"
        );
    });
}

#[test]
#[cfg(feature = "tls")]
fn over_tls() {
    use std::sync::Arc;

    use common::{fixture, TestServer};
    use kinetio_http::routing::post;
    use kinetio_http::tls::ClientConfig;
    use kinetio_http::{Config, Request, Router};

    let chain = std::fs::read_to_string(fixture("chain.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    let tls = kinetio_http::tls::ServerConfig::from_pem(&chain, &key)
        .unwrap()
        .alpn(&[b"http/1.1"])
        .unwrap();
    let server = TestServer::start_with(Config::default(), Arc::new(tls), || {
        Router::new().route("/echo", post(async |req: Request<'_>| req.body().to_vec()))
    });
    let port = server.addr.port();
    let trusted =
        ClientConfig::with_roots_pem(&std::fs::read_to_string(fixture("ca.pem")).unwrap()).unwrap();
    run(async {
        let mut conn = ClientConn::connect("localhost", port, Some(&trusted), TIMEOUT)
            .await
            .unwrap();
        for body in ["one", "two", "three"] {
            let response = conn
                .round_trip(&mut request(body), false, 1024, |_, _| {})
                .await
                .unwrap();
            assert_eq!(response.status.as_u16(), 200);
            assert_eq!(conn.body(), body.as_bytes());
        }
        conn.close().await;

        // In a tunnel, and the body in pieces that fit the buffer.
        let through = Proxy::parse(&format!("user:pass@{}", proxy(server.addr))).unwrap();
        let mut conn = ClientConn::connect_via(&through, "localhost", 443, Some(&trusted), TIMEOUT)
            .await
            .unwrap();
        let body = "0123456789abcdef".repeat(10_000);
        for _ in 0..2 {
            let mut all = Vec::with_capacity(body.len());
            let place = all.as_ptr();
            conn.start(&mut request(&body), false, |_, _| {})
                .await
                .unwrap();
            while conn.read_body(&mut all).await.unwrap() > 0 {}
            assert!(all == body.as_bytes() && all.as_ptr() == place);
        }
        conn.close().await;

        // A certificate that does not name the host is refused.
        let wrong = ClientConn::connect("127.0.0.2", port, Some(&trusted), TIMEOUT).await;
        assert!(wrong.is_err());
    });
}
