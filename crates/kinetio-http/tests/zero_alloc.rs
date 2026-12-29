//! Proves the request path allocates nothing after warmup: parse, route,
//! dispatch through `dyn`, encode and write, on a keep-alive connection.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

use common::TestServer;
use kinetio_http::extract::Json;
use kinetio_http::routing::{get, post};
use kinetio_http::{Config, Request, Response, Router, StatusCode};

thread_local! {
    /// Set on the server thread only, so client allocations are not counted.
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

#[test]
fn request_path_does_not_allocate_after_warmup() {
    let server = TestServer::start(Config::default(), || {
        TRACKED.with(|t| t.set(true));
        Router::new()
            .route("/plaintext", get(async |_: Request<'_>| "Hello, World!"))
            .route(
                "/users/{id}/posts/{post}",
                get(async |req: Request<'_>| {
                    let known = req.param("id") == Some("42") && req.param("post") == Some("7");
                    Response::json(if known {
                        r#"{"ok":true}"#
                    } else {
                        r#"{"ok":false}"#
                    })
                    .header("cache-control", "no-store")
                }),
            )
            .route(
                "/hello/{name}",
                get(async |req: Request<'_>| {
                    let name = req.param("name").unwrap_or("?");
                    Response::text_fmt(format_args!("hello {name}"))
                }),
            )
            .route("/sum", get(async |_: Request<'_>| Json([1u32, 2, 3])))
            .route(
                "/turn",
                post(async |req: Request<'_>| {
                    // Not ready for a while, like a handler that asks a
                    // database.
                    for _ in 0..3 {
                        kinetio::yield_now().await;
                    }
                    Response::text_fmt(format_args!("{} bytes", req.body().len()))
                }),
            )
            .route(
                "/echo",
                post(async |req: Request<'_>| {
                    // More headers than a small list would hold.
                    let mut response = Response::new(StatusCode::OK);
                    for _ in 0..10 {
                        response = response.header("x-many", "1");
                    }
                    response.body(if req.body() == b"hello world" {
                        "yes"
                    } else {
                        "no"
                    })
                }),
            )
    });
    let mut client = server.connect();
    let plain =
        b"GET /plaintext HTTP/1.1\r\nHost: bench\r\nAccept: */*\r\nUser-Agent: test\r\n\r\n";
    let json = b"GET /users/42/posts/7?verbose=1 HTTP/1.1\r\nHost: bench\r\nAccept: application/json\r\n\r\n";

    let hello = b"GET /hello/bench HTTP/1.1\r\nHost: bench\r\n\r\n";
    let sum = b"GET /sum HTTP/1.1\r\nHost: bench\r\n\r\n";
    let sized = b"POST /echo HTTP/1.1\r\nHost: bench\r\nContent-Length: 11\r\n\r\nhello world";
    let chunked = b"POST /echo HTTP/1.1\r\nHost: bench\r\nTransfer-Encoding: chunked\r\n\r\n\
        5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";

    let small = b"POST /turn HTTP/1.1\r\nHost: bench\r\nContent-Length: 5\r\n\r\nhello";
    // More than one read brings.
    let mut large = b"POST /turn HTTP/1.1\r\nHost: bench\r\nContent-Length: 30000\r\n\r\n".to_vec();
    large.resize(large.len() + 30_000, b'x');

    let round = |client: &mut common::Client| {
        let r = client.request(plain);
        assert_eq!((r.status, r.text()), (200, "Hello, World!"));
        let r = client.request(json);
        assert_eq!((r.status, r.text()), (200, r#"{"ok":true}"#));
        assert_eq!(client.request(hello).text(), "hello bench");
        assert_eq!(client.request(sum).text(), "[1,2,3]");
        assert_eq!(client.request(sized).text(), "yes");
        assert_eq!(client.request(chunked).text(), "yes");
        assert_eq!(client.request(small).text(), "5 bytes");
        assert_eq!(client.request(small).text(), "5 bytes");
        assert_eq!(client.request(&large).text(), "30000 bytes");
        assert_eq!(client.request(&large).text(), "30000 bytes");
        // Two pipelined requests in one packet.
        client.send(&[&plain[..], &json[..]].concat());
        assert_eq!(client.read_reply(false).status, 200);
        assert_eq!(client.read_reply(false).status, 200);
    };

    for _ in 0..50 {
        round(&mut client);
    }
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    for _ in 0..500 {
        round(&mut client);
    }
    let after = ALLOCATIONS.load(Ordering::Relaxed);
    assert_eq!(after - before, 0, "server allocated during 6000 requests");
    assert!(before > 0, "the counter is not wired to the server thread");
}
