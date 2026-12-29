//! Memory in use must not grow with the number of connections served,
//! however they end.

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
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use common::TestServer;
use kinetio_http::grpc::{Health, Routes};
use kinetio_http::routing::{get, post};
use kinetio_http::{Config, Request, Router};

thread_local! {
    /// Set on the server thread only, which allocates and frees all the
    /// memory of the connections on it.
    static TRACKED: Cell<bool> = const { Cell::new(false) };
}

static LIVE: AtomicI64 = AtomicI64::new(0);

fn count(bytes: i64) {
    if TRACKED.try_with(Cell::get).unwrap_or(false) {
        LIVE.fetch_add(bytes, Ordering::Relaxed);
    }
}

struct Counting;

// SAFETY: defers to the system allocator; the counter has no effect on
// the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as i64);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as i64));
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(new_size as i64 - layout.size() as i64);
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: t\r\n\r\n";

/// What a client sends before it goes away.
const WAYS: [&[u8]; 11] = [
    b"",
    b"GET / HT",
    b"GET /missing HTTP/1.1\r\nHost: t\r\n\r\n",
    b"nonsense\r\n\r\n",
    b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\nshort",
    b"POST /echo HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe",
    b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n",
    b"GET /panic HTTP/1.1\r\nHost: t\r\n\r\n",
    // An HTTP/2 preface, SETTINGS, and a request left unfinished.
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\x03\x01\x04\0\0\0\x01\x82\x86\x84",
    // Calls that wait for a change that never comes, over gRPC-Web and
    // over HTTP/2.
    b"POST /grpc.health.v1.Health/Watch HTTP/1.1\r\nHost: t\r\n\
      Content-Type: application/grpc-web+proto\r\nContent-Length: 5\r\n\r\n\0\0\0\0\0",
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\
      \0\0\x33\x01\x04\0\0\0\x01\x83\x86\x04\x1c/grpc.health.v1.Health/Watch\
      \x0f\x10\x10application/grpc\0\0\x05\0\x01\0\0\0\x01\0\0\0\0\0",
];

#[test]
fn connections_leave_no_memory_behind() {
    let server = TestServer::start(Config::default(), || {
        TRACKED.with(|t| t.set(true));
        let router = Router::new()
            .route("/", get(async |_: Request<'_>| "home"))
            .route("/big", get(async |_: Request<'_>| vec![b'x'; 300_000]))
            .route("/echo", post(async |req: Request<'_>| req.body().to_vec()))
            .route(
                "/slow",
                get(async |_: Request<'_>| {
                    kinetio::time::sleep(Duration::from_millis(20)).await;
                    "slow"
                }),
            )
            .route(
                "/panic",
                get(async |req: Request<'_>| -> &'static str {
                    assert!(req.path().is_empty(), "expected by the test");
                    ""
                }),
            );
        Routes::new().add_service(Health::new()).fallback(router)
    });

    let round = || {
        for way in WAYS {
            // Alone, and after requests whose responses are never read.
            for before in [0, 3] {
                let mut stream = TcpStream::connect(server.addr).unwrap();
                let _ = stream.write_all(&REQUEST.repeat(before));
                let _ = stream.write_all(way);
            }
            let mut client = server.connect();
            assert_eq!(client.request(REQUEST).text(), "home");
        }
        let mut stream = TcpStream::connect(server.addr).unwrap();
        let _ = stream.write_all(&b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n".repeat(4));
    };
    let settled = || {
        std::thread::sleep(Duration::from_millis(300));
        LIVE.load(Ordering::Relaxed)
    };

    for _ in 0..40 {
        round();
    }
    let before = settled();
    for _ in 0..120 {
        round();
    }
    let after = settled();
    assert!(before > 0, "the counter is not wired to the server thread");
    // Pools and queues may still settle a little; 4080 more connections
    // that each left something behind would show.
    let grown = after - before;
    assert!(grown < 128 * 1024, "{grown} bytes more in use");
}
