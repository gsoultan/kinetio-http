//! The HTTP/1.1 connection driver (which also spots HTTP/2 connections
//! and hands them over): reads requests with kinetio, runs the
//! service, writes responses.

use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::pin;
use std::rc::Rc;
use std::time::Instant;

use kinetio_http_codec::h1::{
    decode_chunked, encode_head, parse_head, BodyFraming, Head, Limits, ParseError, CONTINUE,
    MAX_HEADERS,
};
use kinetio_http_codec::h2::frame::PREFACE;
use kinetio_http_core::{
    Body, HeaderIndex, Headers, Method, Request, Response, StatusCode, Version,
};
use kinetio_http_service::Service;

use crate::h1_stream::Mode;
use crate::io::Io;
use crate::server::{Config, CoreState};

/// Bodies up to this size are copied next to the head and sent in one write.
const INLINE_BODY: usize = 16 * 1024;

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 2048;

/// Read buffers that grew beyond this are shrunk between requests.
const KEEP_CAPACITY: usize = 64 * 1024;

/// Responses to pipelined requests are held back and sent together, in
/// one write, until this many bytes are waiting.
const MAX_PENDING: usize = 64 * 1024;

enum ReadError {
    /// The peer closed the connection or the read failed.
    Closed,
    /// The deadline passed.
    TimedOut,
}

/// Why the connection stops reading requests.
enum Stop {
    /// Close without a response.
    Close,
    /// Answer with this status, then close.
    Reject(StatusCode),
}

impl From<ParseError> for Stop {
    fn from(e: ParseError) -> Stop {
        Stop::Reject(e.status())
    }
}

/// Counts a request in `CoreState::busy` while it is alive.
struct Busy<'a>(&'a CoreState);

impl<'a> Busy<'a> {
    fn new(state: &'a CoreState) -> Busy<'a> {
        state.busy.set(state.busy.get().saturating_add(1));
        Busy(state)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.busy.set(self.0.busy.get().saturating_sub(1));
    }
}

struct Conn<'a> {
    stream: &'a Io,
    /// Bytes received and not yet consumed; requests are parsed in place.
    buf: Vec<u8>,
    /// Reused for every response head (and small bodies). Between
    /// requests it may hold responses not yet sent: see `respond`.
    out: Vec<u8>,
    config: Config,
    limits: Limits,
    /// Counted in `CoreState::busy` while `out` holds unsent responses,
    /// so that a graceful shutdown waits for them.
    state: Rc<CoreState>,
}

impl Conn<'_> {
    /// Send the responses held back in `out`. Returns whether the
    /// connection is still usable.
    async fn flush(&mut self) -> bool {
        if self.out.is_empty() {
            return true;
        }
        let out = std::mem::take(&mut self.out);
        let (ok, mut out) = self.write(out).await;
        out.clear();
        if out.capacity() > KEEP_CAPACITY {
            out = Vec::with_capacity(1024);
        }
        self.out = out;
        let busy = &self.state.busy;
        busy.set(busy.get().saturating_sub(1));
        ok
    }

    /// Read more bytes into `buf`, giving up at `deadline`. Responses
    /// held back are sent first, since the peer may be waiting for them.
    async fn fill(&mut self, deadline: Instant) -> Result<(), ReadError> {
        if !self.flush().await {
            return Err(ReadError::Closed);
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ReadError::TimedOut)?;
        let mut buf = std::mem::take(&mut self.buf);
        if buf.capacity() - buf.len() < MIN_READ {
            buf.reserve(MIN_READ.max(buf.len()));
        }
        // On timeout the read is cancelled and kinetio frees the buffer once
        // the kernel lets go of it; the connection is closed either way.
        match kinetio::time::timeout(remaining, self.stream.read(buf)).await {
            Ok((Ok(n), buf)) if n > 0 => {
                self.buf = buf;
                Ok(())
            }
            Ok(_) => Err(ReadError::Closed),
            Err(_) => Err(ReadError::TimedOut),
        }
    }

    async fn write(&mut self, out: Vec<u8>) -> (bool, Vec<u8>) {
        let (result, out) = self.stream.write_all(out).await;
        (result.is_ok(), out)
    }

    /// Send `response`. Returns whether the connection is still usable.
    ///
    /// With `hold` set, a small response may instead stay in `out`, after
    /// any held before it, to go out with the next write: the caller sets
    /// it when another request is already waiting in `buf`, so a client
    /// that pipelines gets its responses in one write instead of one each.
    /// Whatever is held is sent before the connection next waits to read.
    async fn respond(
        &mut self,
        response: Response,
        head_only: bool,
        keep_alive: bool,
        hold: bool,
    ) -> bool {
        let (status, headers, body) = response.into_parts();
        let was_holding = !self.out.is_empty();
        let mut out = std::mem::take(&mut self.out);
        encode_head(
            &mut out,
            status,
            &headers,
            body.len(),
            keep_alive,
            &crate::date::now(),
        );
        let send_body = !head_only && !status.is_bodyless() && !body.is_empty();
        if send_body && body.len() <= INLINE_BODY {
            out.extend_from_slice(body.as_bytes());
        }
        let large = send_body && body.len() > INLINE_BODY;
        if hold && keep_alive && !large && out.len() < MAX_PENDING {
            if !was_holding {
                let busy = &self.state.busy;
                busy.set(busy.get().saturating_add(1));
            }
            self.out = out;
            return true;
        }
        self.out = out;
        if !was_holding {
            // `flush` releases a hold; this response takes one for itself.
            let busy = &self.state.busy;
            busy.set(busy.get().saturating_add(1));
        }
        let mut ok = self.flush().await;
        if ok && send_body && body.len() > INLINE_BODY {
            // Large bodies go to the kernel from their own memory, uncopied.
            ok = match body {
                Body::Static(bytes) => self.stream.write_all(bytes).await.0.is_ok(),
                Body::Owned(bytes) => self.stream.write_all(bytes).await.0.is_ok(),
                _ => true,
            };
        }
        ok
    }

    /// Wait until `buf` holds a complete request head.
    async fn read_head(
        &mut self,
        index: &mut [HeaderIndex; MAX_HEADERS],
    ) -> Result<(Head, Instant), Stop> {
        // An idle connection waits for the keep-alive timeout; once a
        // request has started, the whole of it must arrive in time.
        let mut deadline = None;
        loop {
            if !self.buf.is_empty() {
                let started =
                    *deadline.get_or_insert_with(|| Instant::now() + self.config.request_timeout);
                // The body limit is for requests held in memory; whether
                // this is one is only known once the service has seen
                // the head.
                let limits = Limits {
                    max_body: usize::MAX,
                    ..self.limits
                };
                if let Some(head) = parse_head(&self.buf, index, &limits)? {
                    return Ok((head, started));
                }
            }
            let until = deadline.unwrap_or_else(|| Instant::now() + self.config.keep_alive_timeout);
            let idle = self.buf.is_empty();
            match self.fill(until).await {
                Ok(()) => {}
                Err(ReadError::TimedOut) if !idle => {
                    return Err(Stop::Reject(StatusCode::REQUEST_TIMEOUT))
                }
                Err(_) => return Err(Stop::Close),
            }
        }
    }

    /// Wait until the body described by `head` is in `buf`. Returns the
    /// body's range and the total bytes the request occupies.
    async fn read_body(
        &mut self,
        head: &Head,
        deadline: Instant,
    ) -> Result<((usize, usize), usize), Stop> {
        let start = head.head_len;
        if matches!(head.framing, BodyFraming::Length(n) if n > self.limits.max_body) {
            return Err(Stop::Reject(StatusCode::PAYLOAD_TOO_LARGE));
        }
        let complete = match head.framing {
            BodyFraming::None => true,
            BodyFraming::Length(n) => self.buf.len() >= start.saturating_add(n),
            BodyFraming::Chunked => false,
        };
        if head.expect_continue && !complete {
            let (ok, _) = self.stream.write_all(CONTINUE).await;
            if ok.is_err() {
                return Err(Stop::Close);
            }
        }
        match head.framing {
            BodyFraming::None => Ok(((start, start), start)),
            BodyFraming::Length(n) => {
                let end = start.saturating_add(n);
                while self.buf.len() < end {
                    self.fill_body(deadline).await?;
                }
                Ok(((start, end), end))
            }
            BodyFraming::Chunked => {
                // The raw encoding may be larger than the decoded body;
                // bound it so tiny chunks cannot grow the buffer forever.
                let raw_limit = self.limits.max_body.saturating_mul(2).saturating_add(4096);
                loop {
                    let raw = self.buf.get_mut(start..).unwrap_or(&mut []);
                    if let Some(done) = decode_chunked(raw, self.limits.max_body)? {
                        let end = start.saturating_add(done.body_len);
                        return Ok(((start, end), start.saturating_add(done.consumed)));
                    }
                    if raw.len() > raw_limit {
                        return Err(Stop::Reject(StatusCode::PAYLOAD_TOO_LARGE));
                    }
                    self.fill_body(deadline).await?;
                }
            }
        }
    }

    async fn fill_body(&mut self, deadline: Instant) -> Result<(), Stop> {
        self.fill(deadline).await.map_err(|e| match e {
            ReadError::TimedOut => Stop::Reject(StatusCode::REQUEST_TIMEOUT),
            ReadError::Closed => Stop::Close,
        })
    }

    /// End the connection, with a response if `stop` calls for one.
    async fn stop(&mut self, stop: Stop, state: &CoreState) {
        if let Stop::Reject(status) = stop {
            let _busy = Busy::new(state);
            self.respond(Response::new(status), false, false, false)
                .await;
        } else {
            self.flush().await;
        }
    }

    /// The request whose head is in `buf`, without its body.
    fn head_request<'a>(
        &'a self,
        head: &Head,
        index: &'a [HeaderIndex; MAX_HEADERS],
        peer: SocketAddr,
    ) -> Option<Request<'a>> {
        let target = self
            .buf
            .get(head.target.0..head.target.1)
            .and_then(|t| std::str::from_utf8(t).ok())?;
        let head_bytes = self.buf.get(..head.head_len)?;
        let headers = Headers::new(head_bytes, index.get(..head.header_count)?);
        Some(Request::new(head.method, target, head.version, headers, &[]).with_peer(Some(peer)))
    }

    /// Whether the service wants this request as a stream.
    fn wants_stream<S: Service>(
        &self,
        service: &S,
        head: &Head,
        index: &[HeaderIndex; MAX_HEADERS],
        peer: SocketAddr,
    ) -> bool {
        self.head_request(head, index, peer)
            .is_some_and(|request| service.is_stream(&request))
    }

    /// Serve the request whose head is in `buf` as a stream. Returns
    /// whether the connection can serve another request.
    async fn stream<S: Service>(
        &mut self,
        service: &S,
        head: &Head,
        index: &[HeaderIndex; MAX_HEADERS],
        peer: SocketAddr,
        state: &CoreState,
    ) -> bool {
        if !self.flush().await {
            return false;
        }
        // The head stays where the request points into it; what follows
        // it moves to a buffer of its own that the body is read through.
        let rest = self.buf.split_off(head.head_len.min(self.buf.len()));
        let mode = Mode {
            chunked: head.version == Version::Http11,
            head_only: head.method == Method::Head,
            keep_alive: head.keep_alive && !state.draining.get(),
            upgrade: false,
            write_timeout: self.config.request_timeout,
        };
        let Some(request) = self.head_request(head, index, peer) else {
            return false;
        };
        let mode = Mode {
            upgrade: mode.chunked && request.header("upgrade").is_some(),
            ..mode
        };
        let rest = crate::h1_stream::serve(
            self.stream,
            service,
            request,
            head.framing,
            head.expect_continue,
            rest,
            mode,
        )
        .await;
        match rest {
            Some(rest) if !state.draining.get() => {
                self.buf = rest;
                true
            }
            _ => false,
        }
    }

    /// Drop the first `consumed` bytes, keeping any pipelined request.
    fn consume(&mut self, consumed: usize) {
        if consumed >= self.buf.len() {
            self.buf.clear();
        } else {
            self.buf.drain(..consumed);
        }
        if self.buf.is_empty() && self.buf.capacity() > KEEP_CAPACITY {
            self.buf = Vec::with_capacity(self.config.read_buffer_size);
        }
    }
}

/// Serve one connection until it closes.
pub(crate) async fn serve<S: Service + 'static>(
    stream: &Io,
    peer: SocketAddr,
    service: Rc<S>,
    config: Config,
    state: Rc<CoreState>,
) {
    let mut conn = Conn {
        stream,
        buf: Vec::with_capacity(config.read_buffer_size),
        out: Vec::with_capacity(1024),
        config,
        limits: Limits {
            max_head: config.max_head_size,
            max_body: config.max_body_size,
        },
        state: state.clone(),
    };
    // An HTTP/2 client that knows the server speaks HTTP/2 opens with a
    // fixed preface no HTTP/1 request can start with (RFC 9113 section
    // 3.3). Wait just long enough to tell the two apart.
    loop {
        let n = conn.buf.len().min(PREFACE.len());
        if conn.buf.get(..n) != PREFACE.get(..n) {
            break;
        }
        if n == PREFACE.len() {
            return crate::h2::serve(conn.stream, peer, service, config, state, conn.buf).await;
        }
        if conn
            .fill(Instant::now() + conn.config.keep_alive_timeout)
            .await
            .is_err()
        {
            return;
        }
    }

    let mut index = [HeaderIndex::default(); MAX_HEADERS];

    loop {
        if state.draining.get() {
            conn.flush().await;
            return;
        }
        let (head, deadline) = match conn.read_head(&mut index).await {
            Ok(head) => head,
            Err(stop) => return conn.stop(stop, &state).await,
        };
        if conn.wants_stream(&*service, &head, &index, peer) {
            let _busy = Busy::new(&state);
            if !conn.stream(&*service, &head, &index, peer, &state).await {
                return;
            }
            continue;
        }
        let (body, consumed) = match conn.read_body(&head, deadline).await {
            Ok(body) => body,
            Err(stop) => return conn.stop(stop, &state).await,
        };

        let busy = Busy::new(&state);
        let (response, panicked) = {
            let target = conn
                .buf
                .get(head.target.0..head.target.1)
                .and_then(|t| std::str::from_utf8(t).ok());
            let head_bytes = conn.buf.get(..head.head_len).unwrap_or(&[]);
            let headers = Headers::new(head_bytes, index.get(..head.header_count).unwrap_or(&[]));
            let body = conn.buf.get(body.0..body.1).unwrap_or(&[]);
            match target {
                Some(target) => {
                    let request = Request::new(head.method, target, head.version, headers, body)
                        .with_peer(Some(peer));
                    call(&*service, request).await
                }
                // Unreachable: the parser only accepts ASCII targets.
                None => (Response::new(StatusCode::BAD_REQUEST), true),
            }
        };

        // A panicking handler may have left shared state half-updated for
        // this connection, so the connection is not reused.
        let keep_alive = head.keep_alive && !panicked && !state.draining.get();
        // Hold the response back if the next request has already arrived
        // whole: its response can go out in the same write.
        let hold = keep_alive && next_head_ready(conn.buf.get(consumed..).unwrap_or(&[]));
        let ok = conn
            .respond(response, head.method == Method::Head, keep_alive, hold)
            .await;
        drop(busy);
        if !ok || !keep_alive {
            return;
        }
        conn.consume(consumed);
    }
}

/// Whether `rest` holds the end of a request head, so that parsing it
/// needs no read. A body it may still lack is not waited for here: if it
/// is missing, the read that fetches it sends what was held first.
fn next_head_ready(rest: &[u8]) -> bool {
    rest.len() >= 4 && rest.windows(4).any(|w| w == b"\r\n\r\n")
}

/// Run the service, turning a panic into `500 Internal Server Error`.
/// Returns the response and whether the service panicked.
pub(crate) async fn call<S: Service>(service: &S, request: Request<'_>) -> (Response, bool) {
    match catch(service.call(request)).await {
        Ok(response) => (response, false),
        Err(()) => (Response::new(StatusCode::INTERNAL_SERVER_ERROR), true),
    }
}

/// Run `future` to completion; `Err` if it panicked.
pub(crate) async fn catch<F: Future>(future: F) -> Result<F::Output, ()> {
    let mut future = pin!(future);
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(_) => std::task::Poll::Ready(Err(())),
        },
    )
    .await
}
