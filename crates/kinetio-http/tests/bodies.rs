//! Large bodies in both directions between `ClientConn` and a streamed
//! service: sent in pieces, with lengths and in chunks, cut short, refused
//! part way, and without allocating once warm.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::TestServer;
use kinetio::fs::File;
use kinetio_http::client::{ClientConn, ClientError, ConnError};
use kinetio_http::stream::{write_file, BodyReader, ResponseWriter};
use kinetio_http::{Config, HeaderList, Method, Request, Response, Service, StatusCode};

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

const TIMEOUT: Duration = Duration::from_secs(10);
/// How the server sends its bodies.
const PIECE: usize = 64 * 1024;

/// The byte at `at` of every body here, so that a piece lost, repeated or
/// moved shows.
fn byte(at: usize) -> u8 {
    (at % 251) as u8
}

fn fill(piece: &mut Vec<u8>, from: usize, len: usize) {
    piece.clear();
    piece.extend((from..from + len).map(byte));
}

struct Bodies {
    /// The handlers' buffer, kept between requests.
    spare: RefCell<Vec<Vec<u8>>>,
}

impl Bodies {
    fn new() -> Bodies {
        Bodies {
            spare: RefCell::new(Vec::with_capacity(8)),
        }
    }
}

impl Service for Bodies {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }

    fn is_stream(&self, _: &Request<'_>) -> bool {
        true
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut out: ResponseWriter) {
        let size = |name| req.query_param(name).and_then(|v| v.parse::<usize>().ok());
        let mut buf = self
            .spare
            .borrow_mut()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(PIECE));
        match req.path() {
            // The body must be `size` bytes of the pattern.
            "/put" => {
                let mut at = 0;
                loop {
                    buf.clear();
                    match body.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(_) => {
                            assert!(buf.iter().enumerate().all(|(i, b)| *b == byte(at + i)));
                            at += buf.len();
                        }
                        Err(_) => return,
                    }
                }
                // Not ready for a while, like a handler that has something
                // to do with the body.
                for _ in 0..3 {
                    kinetio::yield_now().await;
                }
                let right = Some(at) == size("size");
                let status = if right {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_REQUEST
                };
                out.respond(status, HeaderList::new());
            }
            // `size` bytes, of which only `send` are written.
            "/get" => {
                let size = size("size").unwrap();
                let send = req.query_param("send").map_or(size, |v| v.parse().unwrap());
                let mut headers = HeaderList::new();
                headers
                    .insert_fmt("x-size", format_args!("{size}"))
                    .unwrap();
                out.send_sized_head(StatusCode::OK, headers, size as u64);
                if req.method() == Method::Head {
                    return;
                }
                let mut at = 0;
                while at < send {
                    let n = PIECE.min(send - at);
                    fill(&mut buf, at, n);
                    if out.write_vec(&mut buf).await.is_err() {
                        return;
                    }
                    at += n;
                }
                if req.query_param("abort").is_some() {
                    out.abort();
                }
            }
            // `size` bytes of the file at `path`, from `pos`.
            "/file" => {
                let (size, pos) = (size("size").unwrap(), size("pos").unwrap());
                let file = File::open(&*req.query_param("path").unwrap())
                    .await
                    .unwrap();
                if req.query_param("chunked").is_none() {
                    out.send_sized_head(StatusCode::OK, HeaderList::new(), size as u64 + 6);
                }
                let sent = async {
                    out.write(b"<<<").await?;
                    write_file(&mut out, file, pos as u64, size as u64).await?;
                    out.write(b">>>").await?;
                    std::io::Result::Ok(())
                }
                .await;
                if let Err(error) = sent {
                    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
                    out.abort();
                }
            }
            "/refuse" => out.respond(StatusCode::FORBIDDEN, HeaderList::new()),
            _ => out.respond(StatusCode::NOT_FOUND, HeaderList::new()),
        }
        self.spare.borrow_mut().push(buf);
    }
}

fn server(tracked: bool) -> TestServer {
    TestServer::start(Config::default(), move || {
        TRACKED.with(|t| t.set(tracked));
        Bodies::new()
    })
}

async fn connect(server: &TestServer) -> ClientConn {
    ClientConn::connect("127.0.0.1", server.addr.port(), None, TIMEOUT)
        .await
        .unwrap()
}

/// Upload `size` bytes in pieces of `piece`.
async fn put(
    conn: &mut ClientConn,
    head: &mut Vec<u8>,
    buf: &mut Vec<u8>,
    size: usize,
    piece: usize,
    chunked: bool,
) -> Result<u16, ConnError> {
    use std::io::Write;
    head.clear();
    write!(head, "PUT /put?size={size} HTTP/1.1\r\nhost: t\r\n").unwrap();
    if chunked {
        head.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
    } else {
        write!(head, "content-length: {size}\r\n\r\n").unwrap();
    }
    let length = (!chunked).then_some(size as u64);
    conn.send_head(head, length).await?;
    let mut at = 0;
    while at < size {
        let n = piece.min(size - at);
        fill(buf, at, n);
        conn.send_body(buf).await?;
        assert_eq!(buf.len(), n);
        at += n;
    }
    let response = conn.respond(|_, _| {}).await?;
    buf.clear();
    while conn.read_body(buf).await.unwrap() > 0 {}
    Ok(response.status.as_u16())
}

async fn get(
    conn: &mut ClientConn,
    head: &mut Vec<u8>,
    buf: &mut Vec<u8>,
    size: usize,
    more: &str,
) -> Result<usize, ClientError> {
    use std::io::Write;
    head.clear();
    write!(
        head,
        "GET /get?size={size}{more} HTTP/1.1\r\nhost: t\r\n\r\n"
    )
    .unwrap();
    conn.start(head, false, |name, value| {
        assert_ne!(name, "transfer-encoding");
        if name == "content-length" {
            // Zero in a 500 that took the response's place.
            let length: usize = value.parse().unwrap();
            assert!(length == size || length == 0);
        }
    })
    .await
    .map_err(|e| e.error)?;
    let mut at = 0;
    loop {
        buf.clear();
        let n = conn.read_body(buf).await?;
        if n == 0 {
            return Ok(at);
        }
        assert!(buf.iter().enumerate().all(|(i, b)| *b == byte(at + i)));
        at += n;
    }
}

#[test]
fn bodies_of_every_size_arrive_whole() {
    let server = server(false);
    kinetio::Runtime::new().unwrap().block_on(async {
        let mut conn = connect(&server).await;
        let (mut head, mut buf) = (Vec::new(), Vec::new());
        for size in [0, 1, 100, 16_384, 16_385, 65_536, 65_537, 1_000_003] {
            for piece in [997, 16_384, 65_536, 300_000] {
                for chunked in [false, true] {
                    let status = put(&mut conn, &mut head, &mut buf, size, piece, chunked).await;
                    assert_eq!(status.unwrap(), 200, "{size} in {piece}, {chunked}");
                    assert!(conn.is_reusable());
                }
            }
            let got = get(&mut conn, &mut head, &mut buf, size, "").await;
            assert_eq!(got.unwrap(), size);
            assert!(conn.is_reusable());
        }

        // The answer to HEAD announces the length and has no body.
        let mut request = b"HEAD /get?size=5000 HTTP/1.1\r\nhost: t\r\n\r\n".to_vec();
        let mut length = None;
        let response = conn
            .start(&mut request, true, |name, value| {
                if name == "content-length" {
                    length = Some(value.to_owned());
                }
            })
            .await
            .unwrap();
        assert!(response.reusable);
        assert_eq!(length.as_deref(), Some("5000"));
        let got = get(&mut conn, &mut head, &mut buf, 10, "").await;
        assert_eq!(got.unwrap(), 10);
    });
}

#[test]
fn a_body_that_ends_early_fails() {
    let server = server(false);
    kinetio::Runtime::new().unwrap().block_on(async {
        let (mut head, mut buf) = (Vec::new(), Vec::new());
        for more in ["&send=999", "&send=70000", "&send=0", "&send=70000&abort=1"] {
            let mut conn = connect(&server).await;
            let got = get(&mut conn, &mut head, &mut buf, 100_000, more).await;
            // Cut off, or a 500 that is shorter than the test's size says.
            assert!(got.is_err() || got.unwrap() == 0, "{more}");
            assert!(!conn.is_reusable(), "{more}");
        }
    });
}

#[test]
fn the_announced_length_is_kept_by_the_client() {
    let server = server(false);
    kinetio::Runtime::new().unwrap().block_on(async {
        let refused = |e: ConnError| assert!(matches!(e.error, ClientError::InvalidRequest(_)));
        let mut conn = connect(&server).await;
        refused(conn.send_body(&mut b"x".to_vec()).await.unwrap_err());
        refused(conn.respond(|_, _| {}).await.unwrap_err());

        let mut head = b"PUT /put?size=3 HTTP/1.1\r\nhost: t\r\ncontent-length: 3\r\n\r\n".to_vec();
        conn.send_head(&mut head, Some(3)).await.unwrap();
        refused(conn.send_body(&mut vec![0; 4]).await.unwrap_err());
        conn.send_body(&mut vec![0, 1]).await.unwrap();
        refused(conn.respond(|_, _| {}).await.unwrap_err());
        assert!(!conn.is_reusable());
        refused(conn.send_head(&mut head, Some(3)).await.unwrap_err());
    });
}

/// The server refuses at once and closes; the client still gets to know
/// why, or an error, but never waits forever or takes it for a success.
#[test]
fn a_refusal_ends_an_upload() {
    let server = server(false);
    kinetio::Runtime::new().unwrap().block_on(async {
        for chunked in [false, true] {
            let mut conn = connect(&server).await;
            let framing = if chunked {
                "transfer-encoding: chunked"
            } else {
                "content-length: 1000000000"
            };
            let mut head = format!("PUT /refuse HTTP/1.1\r\nhost: t\r\n{framing}\r\n\r\n");
            let mut head = std::mem::take(&mut head).into_bytes();
            let length = (!chunked).then_some(1_000_000_000);
            conn.send_head(&mut head, length).await.unwrap();
            let mut piece = vec![7; 100_000];
            let mut sent = 0u64;
            let error = loop {
                match conn.send_body(&mut piece).await {
                    Ok(()) => sent += piece.len() as u64,
                    Err(e) => break e,
                }
                assert!(sent < 900_000_000, "nobody stopped the upload");
            };
            assert!(matches!(error.error, ClientError::Io(_)));
            if let Ok(response) = conn.respond(|_, _| {}).await {
                assert_eq!(response.status, StatusCode::FORBIDDEN);
                assert!(!response.reusable);
            }
            assert!(!conn.is_reusable());
        }
    });
}

/// A file whose bytes are the pattern.
struct Source(std::path::PathBuf);

impl Source {
    fn new(name: &str, size: usize) -> Source {
        let name = format!("kinetio-http-{}-{name}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut bytes = Vec::new();
        fill(&mut bytes, 0, size);
        std::fs::write(&path, bytes).unwrap();
        Source(path)
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Fetch part of a file, and check it if all of it came.
async fn get_file(
    conn: &mut ClientConn,
    (head, buf): (&mut Vec<u8>, &mut Vec<u8>),
    file: &Source,
    (pos, size): (usize, usize),
    more: &str,
) -> Result<usize, ClientError> {
    use std::io::Write;
    let path = file.0.to_str().unwrap();
    head.clear();
    write!(
        head,
        "GET /file?path={path}&pos={pos}&size={size}{more} HTTP/1.1\r\nhost: t\r\n\r\n"
    )
    .unwrap();
    conn.start(head, false, |_, _| {})
        .await
        .map_err(|e| e.error)?;
    buf.clear();
    while conn.read_body(buf).await? > 0 {}
    let body = buf.strip_prefix(b"<<<").unwrap();
    let body = body.strip_suffix(b">>>").unwrap();
    assert!(body.iter().enumerate().all(|(i, b)| *b == byte(pos + i)));
    Ok(body.len())
}

#[test]
fn files_are_sent() {
    const SIZE: usize = 3_000_000;
    let file = Source::new("files", SIZE);
    let server = server(false);
    kinetio::Runtime::new().unwrap().block_on(async {
        let mut conn = connect(&server).await;
        let mut bufs = (Vec::new(), Vec::new());
        for more in ["", "&chunked"] {
            for part in [(0, SIZE), (100_001, 1_000_000), (0, 0), (SIZE - 1, 1)] {
                let bufs = (&mut bufs.0, &mut bufs.1);
                let got = get_file(&mut conn, bufs, &file, part, more).await;
                assert_eq!(got.unwrap(), part.1);
            }
            // The connection is broken off when the file is too short.
            let mut conn = connect(&server).await;
            let bufs = (&mut bufs.0, &mut bufs.1);
            let got = get_file(&mut conn, bufs, &file, (1, SIZE), more).await;
            assert!(got.is_err());
        }
    });
}

#[test]
fn streaming_does_not_allocate_once_warm() {
    let file = Source::new("warm", 1_000_000);
    let server = server(true);
    TRACKED.with(|t| t.set(true));
    let runtime = kinetio::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut conn = connect(&server).await;
        let mut head = Vec::with_capacity(256);
        let mut buf = Vec::with_capacity(PIECE);
        let mut whole = Vec::with_capacity(2_000_000);
        let mut round = async || {
            for (size, chunked) in [(1000, false), (300_000, false), (300_000, true)] {
                let status = put(&mut conn, &mut head, &mut buf, size, PIECE, chunked).await;
                assert_eq!(status.unwrap(), 200);
                let got = get(&mut conn, &mut head, &mut buf, size, "").await;
                assert_eq!(got.unwrap(), size);
                let bufs = (&mut head, &mut whole);
                let got = get_file(&mut conn, bufs, &file, (5, 900_000), "").await;
                assert_eq!(got.unwrap(), 900_000);
            }
        };
        for _ in 0..50 {
            round().await;
        }
        let before = ALLOCATIONS.load(Ordering::Relaxed);
        for _ in 0..200 {
            round().await;
        }
        let after = ALLOCATIONS.load(Ordering::Relaxed);
        assert_eq!(after - before, 0, "allocated during 1800 streamed requests");
        assert!(before > 0, "the counter is not wired up");
    });
}
