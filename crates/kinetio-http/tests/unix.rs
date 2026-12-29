//! Serving on a Unix socket, and `ClientConn` over one.

#![cfg(unix)]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use kinetio::fs::File;
use kinetio_http::client::{ClientConn, ClientError};
use kinetio_http::stream::{write_file, BodyReader, ResponseWriter};
use kinetio_http::{
    serve_unix_on, Config, HeaderList, Request, Response, Service, Shutdown, StatusCode,
};

thread_local! {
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

const LARGE: usize = 3 << 20;
const TIMEOUT: Duration = Duration::from_secs(10);

/// Answers whole requests with who asked, or with a large body, and
/// streamed ones with the body they came with, or with a file.
struct App {
    core: usize,
    served: [&'static AtomicUsize; 2],
    file: PathBuf,
    buffers: Cell<[Vec<u8>; 2]>,
}

impl Service for App {
    async fn call(&self, req: Request<'_>) -> Response {
        self.served[self.core].fetch_add(1, Ordering::Relaxed);
        match req.path() {
            "/large" => Response::new(StatusCode::OK).body(vec![b'x'; LARGE]),
            _ => Response::text(match req.peer() {
                None => "nobody",
                Some(_) => "somebody",
            }),
        }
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
        if req.path() == "/stream/file" {
            response.send_head(StatusCode::OK, HeaderList::new());
            let file = File::open(&self.file).await.unwrap();
            write_file(&mut response, file, 0, LARGE as u64)
                .await
                .unwrap();
        } else {
            let [mut all, mut piece] = self.buffers.take();
            all.clear();
            while body.read(&mut piece).await.unwrap() > 0 {
                all.append(&mut piece);
            }
            // As chunks, or with a length.
            if req.path() == "/stream/sized" {
                let length = 3 + 2 * all.len() as u64;
                response.send_sized_head(StatusCode::OK, HeaderList::new(), length);
            }
            let before = (all.as_ptr(), all.len());
            response.lend(&mut all).await.unwrap();
            response.write(b"and").await.unwrap();
            response.lend(&mut all).await.unwrap();
            assert_eq!((all.as_ptr(), all.len()), before);
            self.buffers.set([all, piece]);
        }
        response.finish(None);
    }
}

struct Server {
    path: PathBuf,
    shutdown: Shutdown,
    threads: Vec<JoinHandle<()>>,
    served: [&'static AtomicUsize; 2],
}

impl Server {
    /// A server on `cores` threads that share one socket.
    fn start(cores: usize) -> Server {
        Server::start_tracked(cores, false)
    }

    /// As `start`; `tracked` says whether its allocations count.
    fn start_tracked(cores: usize, tracked: bool) -> Server {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("kinetio-http-{}-{n}.sock", std::process::id()));
        let file = path.with_extension("file");
        std::fs::write(&file, vec![b'f'; LARGE]).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let shutdown = Shutdown::new();
        let served = [(); 2].map(|()| &*Box::leak(Box::new(AtomicUsize::new(0))));
        let threads = (0..cores)
            .map(|core| {
                let listener = listener.try_clone().unwrap();
                let (shutdown, file) = (shutdown.clone(), file.clone());
                std::thread::spawn(move || {
                    TRACKED.with(|t| t.set(tracked));
                    let app = App {
                        core,
                        served,
                        file,
                        buffers: Cell::default(),
                    };
                    kinetio::Runtime::new()
                        .unwrap()
                        .block_on(serve_unix_on(
                            listener.into(),
                            app,
                            Config::default(),
                            Some(shutdown),
                        ))
                        .unwrap();
                })
            })
            .collect();
        Server {
            path,
            shutdown,
            threads,
            served,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown.shutdown();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(self.path.with_extension("file"));
    }
}

async fn get(conn: &mut ClientConn, path: &str) -> u16 {
    let mut request = format!("GET {path} HTTP/1.1\r\nhost: t\r\n\r\n").into_bytes();
    let response = conn.round_trip(&mut request, false, usize::MAX, |_, _| {});
    response.await.unwrap().status.as_u16()
}

#[test]
fn whole_and_streamed_exchanges() {
    let server = Server::start(1);
    kinetio::Runtime::new().unwrap().block_on(async {
        let mut conn = ClientConn::connect_unix(&server.path, TIMEOUT)
            .await
            .unwrap();
        assert_eq!(get(&mut conn, "/").await, 200);
        assert_eq!(conn.body(), b"nobody");
        assert_eq!(get(&mut conn, "/large").await, 200);
        assert!(conn.body() == vec![b'x'; LARGE]);
        assert_eq!(get(&mut conn, "/stream/file").await, 200);
        assert!(conn.body() == vec![b'f'; LARGE]);

        // A body larger than the socket and every buffer on the way.
        let mut head =
            b"POST /stream/echo HTTP/1.1\r\nhost: t\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
        let sent: Vec<u8> = (0..200_000u32).flat_map(u32::to_le_bytes).collect();
        conn.send_head(&mut head, None).await.unwrap();
        for piece in sent.chunks(20_000) {
            conn.send_body(&mut piece.to_vec()).await.unwrap();
        }
        assert_eq!(conn.respond(|_, _| {}).await.unwrap().status.as_u16(), 200);
        let mut back = Vec::new();
        while conn.read_body(&mut back).await.unwrap() > 0 {}
        assert!(back == [&sent[..], b"and", &sent].concat());
        assert!(conn.is_reusable());
    });
}

/// A client that sends all of a body that is too large before it reads
/// anything still gets the answer.
#[test]
fn a_refusal_reaches_a_client_still_sending() {
    let server = Server::start(1);
    let mut client = UnixStream::connect(&server.path).unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TIMEOUT)).unwrap();
    let length = Config::default().max_body_size + 1;
    let head = format!("POST / HTTP/1.1\r\nhost: t\r\ncontent-length: {length}\r\n\r\n");
    client.write_all(head.as_bytes()).unwrap();
    client.write_all(&vec![b'x'; length]).unwrap();
    let mut answer = String::new();
    client.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
}

#[test]
fn cores_share_one_socket() {
    let server = Server::start(2);
    kinetio::Runtime::new().unwrap().block_on(async {
        for _ in 0..2000 {
            let mut conn = ClientConn::connect_unix(&server.path, TIMEOUT)
                .await
                .unwrap();
            assert_eq!(get(&mut conn, "/").await, 200);
            if server.served.iter().all(|n| n.load(Ordering::Relaxed) > 0) {
                return;
            }
        }
        panic!("one core got every connection");
    });
}

#[test]
fn nobody_listens() {
    kinetio::Runtime::new().unwrap().block_on(async {
        let path = std::env::temp_dir().join("kinetio-http-no-such.sock");
        let error = ClientConn::connect_unix(path, TIMEOUT).await.unwrap_err();
        assert!(matches!(error, ClientError::Connect(_)), "{error}");
        // Longer than a socket's address can be.
        let error = ClientConn::connect_unix("x".repeat(200), TIMEOUT)
            .await
            .unwrap_err();
        assert!(matches!(error, ClientError::Connect(_)), "{error}");
    });
}

#[test]
fn a_warm_connection_does_not_allocate() {
    let server = Server::start_tracked(1, true);
    kinetio::Runtime::new().unwrap().block_on(async {
        let mut conn = ClientConn::connect_unix(&server.path, TIMEOUT)
            .await
            .unwrap();
        let mut requests = ["echo", "sized"].map(|path| {
            let head = format!(
                "POST /stream/{path} HTTP/1.1\r\nhost: t\r\ncontent-length: {SIZE}\r\n\r\n"
            );
            [head.as_bytes(), &[7; SIZE]].concat()
        });
        const SIZE: usize = 300_000;
        let mut round = async |n: usize| {
            for _ in 0..n {
                for request in &mut requests {
                    let reply = conn
                        .round_trip(request, false, usize::MAX, |_, _| {})
                        .await
                        .unwrap();
                    assert_eq!(reply.status.as_u16(), 200);
                    assert_eq!(conn.body().len(), 2 * SIZE + 3);
                }
            }
        };
        round(100).await;
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        round(500).await;
        assert!(before > 0);
        assert_eq!(ALLOCATIONS.load(Ordering::Relaxed) - before, 0);
    });
}
