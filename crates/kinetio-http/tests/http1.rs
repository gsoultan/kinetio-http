//! End-to-end HTTP/1.1 tests over real sockets on a kinetio runtime.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::cell::Cell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use common::{Client, TestServer};
use kinetio_http::routing::{get, post};
use kinetio_http::{Config, Request, Response, Router, Server, Shutdown, StatusCode};

static BIG: [u8; 200_000] = [b'x'; 200_000];

fn app() -> Router {
    let hits = Rc::new(Cell::new(0u64));
    Router::new()
        .route("/", get(async |_: Request<'_>| "home"))
        .route(
            "/hello/{name}",
            get(async |req: Request<'_>| format!("hello {}", req.param("name").unwrap_or("?"))),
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
            "/big/static",
            get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&BIG[..])),
        )
        .route(
            "/big/owned",
            get(async |_: Request<'_>| vec![b'y'; 150_000]),
        )
        .route("/empty", get(async |_: Request<'_>| StatusCode::NO_CONTENT))
        .route(
            "/slow",
            get(async |_: Request<'_>| {
                kinetio::time::sleep(Duration::from_millis(300)).await;
                "slow done"
            }),
        )
        .route(
            "/panic",
            get(async |_: Request<'_>| -> &'static str { panic!("handler exploded") }),
        )
        .route(
            "/peer",
            get(async |req: Request<'_>| req.peer().is_some().to_string()),
        )
}

fn server() -> TestServer {
    TestServer::start(Config::default(), app)
}

fn get_req(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: test\r\n\r\n").into_bytes()
}

#[test]
fn routes_params_and_errors() {
    let server = server();
    let mut c = server.connect();
    let r = c.request(&get_req("/"));
    assert_eq!((r.status, r.text()), (200, "home"));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(r.header("date").map(str::len), Some(29));
    assert!(r.header("connection").is_none());

    let r = c.request(&get_req("/hello/kinetio?x=1"));
    assert_eq!((r.status, r.text()), (200, "hello kinetio"));
    assert_eq!(c.request(&get_req("/missing")).status, 404);
    let r = c.request(b"DELETE /echo HTTP/1.1\r\nHost: t\r\n\r\n");
    assert_eq!((r.status, r.header("allow")), (405, Some("POST")));
    assert_eq!(c.request(&get_req("/peer")).text(), "true");
    let r = c.request(&get_req("/empty"));
    assert_eq!(r.status, 204);
    assert!(r.header("content-length").is_none());
    // The connection survived all of the above.
    assert_eq!(c.request(&get_req("/")).status, 200);
}

#[test]
fn per_core_state_needs_no_locks() {
    let server = server();
    let mut a = server.connect();
    let mut b = server.connect();
    assert_eq!(a.request(&get_req("/count")).text(), "1");
    assert_eq!(b.request(&get_req("/count")).text(), "2");
    assert_eq!(a.request(&get_req("/count")).text(), "3");
}

#[test]
fn bodies_with_content_length_split_across_packets() {
    let server = server();
    let mut c = server.connect();
    c.send(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Type: text/x\r\nContent-Le");
    std::thread::sleep(Duration::from_millis(30));
    c.send(b"ngth: 11\r\n\r\nhello");
    std::thread::sleep(Duration::from_millis(30));
    c.send(b" world");
    let r = c.read_reply(false);
    assert_eq!(
        (r.status, r.text(), r.header("x-kind")),
        (200, "hello world", Some("text/x"))
    );

    let payload = vec![b'z'; 300_000];
    let mut req = format!(
        "POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    req.extend_from_slice(&payload);
    let r = c.request(&req);
    assert_eq!(r.status, 200);
    assert!(r.body == payload);
}

#[test]
fn chunked_request_bodies() {
    let server = server();
    let mut c = server.connect();
    c.send(b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
    std::thread::sleep(Duration::from_millis(30));
    c.send(b"6;x=y\r\n world\r\n0\r\nTrailer: 1\r\n\r\n");
    let r = c.read_reply(false);
    assert_eq!((r.status, r.text()), (200, "hello world"));
    // Framing was consumed exactly: the next request parses cleanly.
    assert_eq!(c.request(&get_req("/")).text(), "home");
}

#[test]
fn pipelined_requests_are_answered_in_order() {
    let server = server();
    let mut c = server.connect();
    let mut batch = get_req("/hello/a");
    batch.extend_from_slice(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc");
    batch.extend_from_slice(&get_req("/hello/c"));
    c.send(&batch);
    assert_eq!(c.read_reply(false).text(), "hello a");
    assert_eq!(c.read_reply(false).text(), "abc");
    assert_eq!(c.read_reply(false).text(), "hello c");
}

#[test]
fn pipelined_responses_are_not_held_for_a_missing_body() {
    // The second request's head is complete but its body is not: the
    // first response must still go out while the server waits for it.
    let server = server();
    let mut c = server.connect();
    let mut batch = get_req("/hello/a");
    batch.extend_from_slice(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\na");
    c.send(&batch);
    assert_eq!(c.read_reply(false).text(), "hello a");
    c.send(b"bc");
    assert_eq!(c.read_reply(false).text(), "abc");
}

#[test]
fn long_pipelines_and_a_closing_request_get_every_response() {
    // Enough requests that the held responses pass the batching limit,
    // then one that closes the connection.
    let server = server();
    let mut c = server.connect();
    let mut batch = Vec::new();
    for i in 0..3000 {
        batch.extend_from_slice(&get_req(&format!("/hello/{i}")));
    }
    batch.extend_from_slice(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    c.send(&batch);
    for i in 0..3000 {
        assert_eq!(c.read_reply(false).text(), format!("hello {i}"));
    }
    let last = c.read_reply(false);
    assert_eq!(
        (last.text(), last.header("connection")),
        ("home", Some("close"))
    );
    assert!(c.is_closed());
}

#[test]
fn head_sends_length_but_no_body() {
    let server = server();
    let mut c = server.connect();
    c.send(b"HEAD /hello/you HTTP/1.1\r\nHost: t\r\n\r\n");
    let r = c.read_reply(true);
    assert_eq!((r.status, r.header("content-length")), (200, Some("9")));
    // No stray body bytes precede the next response.
    assert_eq!(c.request(&get_req("/")).text(), "home");
}

#[test]
fn connection_close_and_http10() {
    let server = server();
    let mut c = server.connect();
    let r = c.request(b"GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    assert_eq!((r.status, r.header("connection")), (200, Some("close")));
    assert!(c.is_closed());

    let mut c = server.connect();
    let r = c.request(b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!((r.status, r.text()), (200, "home"));
    assert!(c.is_closed());

    let mut c = server.connect();
    let r = c.request(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
    assert!(r.header("connection").is_none());
    assert_eq!(c.request(b"GET / HTTP/1.0\r\n\r\n").text(), "home");
}

#[test]
fn large_response_bodies() {
    let server = server();
    let mut c = server.connect();
    let r = c.request(&get_req("/big/static"));
    assert_eq!(r.body.len(), 200_000);
    assert!(r.body.iter().all(|&b| b == b'x'));
    let r = c.request(&get_req("/big/owned"));
    assert_eq!(r.body.len(), 150_000);
    assert!(r.body.iter().all(|&b| b == b'y'));
    assert_eq!(c.request(&get_req("/")).text(), "home");
}

#[test]
fn expect_100_continue() {
    let server = server();
    let mut c = server.connect();
    c.send(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
    let interim = c.read_reply(false);
    assert_eq!(interim.status, 100);
    c.send(b"data");
    assert_eq!(c.read_reply(false).text(), "data");
}

#[test]
fn invalid_requests_get_an_error_and_a_closed_connection() {
    let server = server();
    let cases: [(&[u8], u16); 8] = [
        (b"GARBAGE\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\n\r\n", 400),
        (b"GET / HTTP/1.1\r\nHost: t\r\nBad Header: x\r\n\r\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
        (b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 400),
        (b"BREW / HTTP/1.1\r\nHost: t\r\n\r\n", 501),
        (b"GET / HTTP/3.0\r\nHost: t\r\n\r\n", 505),
        (b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 99999999\r\n\r\n", 413),
    ];
    for (request, status) in cases {
        let mut c = server.connect();
        let r = c.request(request);
        assert_eq!(r.status, status, "{}", String::from_utf8_lossy(request));
        assert_eq!(r.header("connection"), Some("close"));
        assert!(c.is_closed());
    }

    let mut c = server.connect();
    let huge = format!("GET /{} HTTP/1.1\r\nHost: t\r\n\r\n", "a".repeat(20_000));
    assert_eq!(c.request(huge.as_bytes()).status, 431);

    // The server is unharmed.
    assert_eq!(server.connect().request(&get_req("/")).status, 200);
}

#[test]
fn chunked_body_over_the_limit_is_rejected() {
    let mut config = Config::default();
    config.max_body_size = 16;
    let server = TestServer::start(config, app);
    let mut c = server.connect();
    let r = c.request(b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n0123456789abcdef\r\n1\r\nX\r\n0\r\n\r\n");
    assert_eq!(r.status, 413);
}

#[test]
fn a_panicking_handler_becomes_a_500() {
    let server = server();
    let mut c = server.connect();
    let r = c.request(&get_req("/panic"));
    assert_eq!((r.status, r.header("connection")), (500, Some("close")));
    assert!(c.is_closed());
    // Other connections and later requests are unaffected.
    assert_eq!(
        server.connect().request(&get_req("/hello/still-up")).text(),
        "hello still-up"
    );
}

#[test]
fn slow_requests_time_out_and_idle_connections_close() {
    let mut config = Config::default();
    config.request_timeout = Duration::from_millis(200);
    config.keep_alive_timeout = Duration::from_millis(300);
    let server = TestServer::start(config, app);

    // A request that never completes gets 408.
    let mut c = server.connect();
    let started = Instant::now();
    c.send(b"GET / HTTP/1.1\r\nHost: t\r\nX-Partial: ");
    assert_eq!(c.read_reply(false).status, 408);
    assert!(started.elapsed() >= Duration::from_millis(150));
    assert!(c.is_closed());

    // So does a body that never arrives.
    let mut c = server.connect();
    c.send(b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nabc");
    assert_eq!(c.read_reply(false).status, 408);

    // An idle connection is closed silently.
    let mut c = server.connect();
    assert_eq!(c.request(&get_req("/")).status, 200);
    let started = Instant::now();
    assert!(c.is_closed());
    assert!(started.elapsed() >= Duration::from_millis(200));
}

#[test]
fn shutdown_waits_for_requests_in_flight() {
    let server = server();
    let mut busy = server.connect();
    let mut idle = server.connect();
    assert_eq!(idle.request(&get_req("/")).status, 200);
    busy.send(&get_req("/slow"));
    std::thread::sleep(Duration::from_millis(50));

    let addr = server.addr;
    let started = Instant::now();
    server.stop();
    assert!(started.elapsed() < Duration::from_secs(3));

    let r = busy.read_reply(false);
    assert_eq!(
        (r.status, r.text(), r.header("connection")),
        (200, "slow done", Some("close"))
    );
    assert!(idle.is_closed());
    assert!(std::net::TcpStream::connect(addr).is_err());
}

/// A client that was accepted has no way to tell that its first request was
/// not seen. It is answered, and one that says nothing is not waited for long.
#[test]
fn shutdown_waits_for_the_first_request_of_a_connection() {
    let server = server();
    let (mut late, _silent) = (server.connect(), server.connect());
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    let client = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        late.send(&get_req("/"));
        let reply = late.read_reply(false);
        (reply.status, reply.header("connection").map(str::to_owned))
    });
    server.stop();
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(client.join().unwrap(), (200, Some("close".to_owned())));
}

#[test]
fn multi_core_server_serves_and_stops() {
    // Pick a free port, then let every core bind it with SO_REUSEPORT.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let shutdown = Shutdown::new();
    let handle = shutdown.clone();
    let thread = std::thread::spawn(move || {
        Server::bind(addr)
            .unwrap()
            .workers(2)
            .with_shutdown(handle)
            .serve(|core| {
                Router::new().route("/core", get(async move |_: Request<'_>| core.to_string()))
            })
    });

    let mut seen = std::collections::BTreeSet::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while seen.len() < 2 && Instant::now() < deadline {
        let Ok(stream) = std::net::TcpStream::connect(addr) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        drop(stream);
        let mut c = Client::connect(addr);
        seen.insert(c.request(&get_req("/core")).text().to_owned());
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["0", "1"]);

    shutdown.shutdown();
    thread.join().unwrap().unwrap();
}

/// Every request is answered, whichever CPU the kernel receives it on, and
/// also with more workers than CPUs, where nothing is steered.
#[test]
fn a_server_that_steers_by_cpu_serves_and_stops() {
    let cpus = std::thread::available_parallelism().map_or(1, usize::from);
    for workers in [cpus, cpus + 1] {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let shutdown = Shutdown::new();
        let handle = shutdown.clone();
        let thread = std::thread::spawn(move || {
            Server::bind(addr)
                .unwrap()
                .workers(workers)
                .steer_by_cpu(true)
                .with_shutdown(handle)
                .serve(|_| app())
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(addr).is_err() {
            assert!(Instant::now() < deadline, "the server did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
        let clients: Vec<_> = (0..16)
            .map(|_| {
                std::thread::spawn(move || {
                    let mut client = Client::connect(addr);
                    for _ in 0..20 {
                        assert_eq!(client.request(&get_req("/")).text(), "home");
                    }
                })
            })
            .collect();
        for client in clients {
            client.join().unwrap();
        }
        shutdown.shutdown();
        thread.join().unwrap().unwrap();
    }
}
