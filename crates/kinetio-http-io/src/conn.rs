//! The HTTP/1.1 connection driver (which also spots HTTP/2 connections
//! and hands them over): reads requests with kinetio, runs the
//! service, writes responses.

use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::{pin, Pin};
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use kinetio::time::Sleep;
use kinetio_http_codec::h1::{
    encode_head, find_head_end, parse_head, BodyFraming, ChunkedBody, Head, Limits, ParseError,
    CONTINUE, MAX_HEADERS,
};
use kinetio_http_codec::h2::frame::PREFACE;
use kinetio_http_core::{
    pool, Body, HeaderIndex, Headers, Method, Request, Response, StatusCode, Version,
};
use kinetio_http_service::Service;

use crate::balance::{Load, Move};
use crate::h1_stream::{After, Mode};
use crate::io::Io;
use crate::reader::Reader;
use crate::remote::Remote;
use crate::server::{Config, CoreState};

/// Bodies up to this size are copied next to the head and sent in one write.
const INLINE_BODY: usize = 16 * 1024;

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 2048;

/// Initial write buffer.
const WRITE_BUFFER: usize = 1024;

/// Buffers that grew beyond this are shrunk between requests.
const KEEP_CAPACITY: usize = 64 * 1024;

/// Responses to pipelined requests are held back and sent together, in
/// one write, until this many bytes are waiting.
const MAX_PENDING: usize = 64 * 1024;

/// How long a client that was answered before it had sent all of its
/// request may go on sending. See [`linger`].
const LINGER: Duration = Duration::from_secs(5);

/// How long such a client may send nothing before it counts as done.
const LINGER_IDLE: Duration = Duration::from_secs(1);

/// Most of what such a client sends that is read and thrown away.
const LINGER_BYTES: usize = 64 * 1024 * 1024;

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

/// Counts a connection in `CoreState::fresh` until its first request is here.
pub(crate) struct Fresh(Rc<CoreState>);

impl Fresh {
    pub(crate) fn new(state: &Rc<CoreState>) -> Fresh {
        state.fresh.set(state.fresh.get().saturating_add(1));
        Fresh(state.clone())
    }
}

impl Drop for Fresh {
    fn drop(&mut self) {
        self.0.fresh.set(self.0.fresh.get().saturating_sub(1));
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

/// The sending half of a connection, and its clock.
struct Wire<'a> {
    stream: &'a Io,
    /// Responses not yet sent. They are sent before the connection waits
    /// for anything: more bytes, a slow handler, or a streamed exchange.
    out: Vec<u8>,
    /// Whether `out` is counted in `CoreState::busy`, so that a graceful
    /// shutdown waits for it.
    held: bool,
    /// One timer for every wait of the connection. It is moved only when
    /// a wait must end sooner than it would fire; if it fires early the
    /// wait goes on. So the usual request arms and cancels no timer.
    timer: Sleep,
    /// The time when the connection last had to wait. It is read once per
    /// wait instead of for every request.
    now: Instant,
    write_timeout: Duration,
    state: Rc<CoreState>,
}

impl Drop for Wire<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

impl Wire<'_> {
    /// Count the responses in `out` as work in progress.
    fn hold(&mut self) {
        if !self.held {
            self.held = true;
            let busy = &self.state.busy;
            busy.set(busy.get().saturating_add(1));
        }
    }

    fn release(&mut self) {
        if std::mem::take(&mut self.held) {
            let busy = &self.state.busy;
            busy.set(busy.get().saturating_sub(1));
        }
    }

    /// Append `response` to `out`. A body too large to copy is returned,
    /// to be sent with [`Wire::send_body`].
    fn encode(&mut self, response: Response, head_only: bool, keep_alive: bool) -> Option<Body> {
        let (status, headers, body) = response.into_parts();
        self.hold();
        encode_head(
            &mut self.out,
            status,
            &headers,
            body.len(),
            keep_alive,
            &crate::date::at(self.now),
        );
        if !head_only && !status.is_bodyless() {
            if body.len() > INLINE_BODY {
                return Some(body);
            }
            self.out.extend_from_slice(body.as_bytes());
        }
        body.recycle();
        None
    }

    /// The write in `result` has ended. Returns whether it succeeded.
    fn written(&mut self, result: &io::Result<()>, mut out: Vec<u8>) -> bool {
        out.clear();
        if out.capacity() > KEEP_CAPACITY {
            out = Vec::with_capacity(WRITE_BUFFER);
        }
        self.out = out;
        self.release();
        self.now = Instant::now();
        result.is_ok()
    }

    /// Send the responses held back in `out`. Returns whether the
    /// connection is still usable.
    async fn flush(&mut self) -> bool {
        if self.out.is_empty() {
            return true;
        }
        let out = std::mem::take(&mut self.out);
        match self.timed(self.stream.write_all(out)).await {
            Some((result, out)) => self.written(&result, out),
            None => false,
        }
    }

    /// Run a write, giving up on a client that does not take it in time.
    async fn timed<F: Future>(&mut self, write: F) -> Option<F::Output> {
        let deadline = self.now + self.write_timeout;
        let mut write = pin!(write);
        poll_fn(|cx| {
            if let Poll::Ready(done) = write.as_mut().poll(cx) {
                return Poll::Ready(Some(done));
            }
            poll_deadline(&mut self.timer, deadline, cx).map(|()| None)
        })
        .await
    }

    /// Send a large body from its own memory. The client may take as long
    /// as it needs, provided it keeps taking some.
    async fn send_body(&mut self, body: Body) -> bool {
        let stream = self.stream;
        #[cfg(feature = "tls")]
        if let Io::Tls(tls) = stream {
            for piece in body.as_bytes().chunks(MAX_PENDING) {
                if !matches!(self.timed(tls.write_all(piece)).await, Some(Ok(()))) {
                    return false;
                }
                self.now = Instant::now();
            }
            return true;
        }
        match body {
            Body::Static(mut bytes) => {
                while !bytes.is_empty() {
                    match self.timed(stream.write(bytes)).await {
                        Some((Ok(n), _)) if n > 0 => bytes = bytes.get(n..).unwrap_or(&[]),
                        _ => return false,
                    }
                    self.now = Instant::now();
                }
            }
            Body::Owned(bytes) => {
                // One write takes as much as the socket has room for. Only
                // what is left after it is copied, a piece at a time.
                let Some((Ok(n), bytes)) = self.timed(stream.write(bytes)).await else {
                    return false;
                };
                for piece in bytes.get(n..).unwrap_or(&[]).chunks(MAX_PENDING) {
                    self.now = Instant::now();
                    self.out.extend_from_slice(piece);
                    if !self.flush().await {
                        return false;
                    }
                }
            }
            _ => {}
        }
        true
    }
}

/// Wait for `deadline` on a timer that may be set for earlier or later.
fn poll_deadline(timer: &mut Sleep, deadline: Instant, cx: &mut Context<'_>) -> Poll<()> {
    if timer.deadline() > deadline {
        Pin::new(&mut *timer).reset(deadline);
    }
    while Pin::new(&mut *timer).poll(cx).is_ready() {
        if Instant::now() >= deadline {
            return Poll::Ready(());
        }
        Pin::new(&mut *timer).reset(deadline);
    }
    Poll::Pending
}

/// The receiving half of a connection.
struct Input {
    /// Bytes received; requests are parsed in place.
    buf: Vec<u8>,
    /// How much of `buf` has been answered. Moving the rest to the front
    /// waits until there is something to read, so pipelined requests are
    /// not copied once for each request before them.
    start: usize,
}

impl Input {
    /// The bytes received and not yet consumed.
    fn unread(&self) -> &[u8] {
        self.buf.get(self.start..).unwrap_or(&[])
    }

    /// Move the unread bytes to the front of `buf`.
    fn compact(&mut self) {
        if self.start >= self.buf.len() {
            self.buf.clear();
        } else if self.start > 0 {
            self.buf.drain(..self.start);
        }
        self.start = 0;
    }

    /// The request whose head starts the unread bytes. `body` is its
    /// body's range in them.
    fn request<'a>(
        &'a self,
        head: &Head,
        index: &'a [HeaderIndex; MAX_HEADERS],
        body: (usize, usize),
        remote: &'a Remote,
    ) -> Option<Request<'a>> {
        let unread = self.unread();
        let target = unread
            .get(head.target.0..head.target.1)
            .and_then(|t| std::str::from_utf8(t).ok())?;
        let headers = Headers::new(
            unread.get(..head.head_len)?,
            index.get(..head.header_count)?,
        );
        let body = unread.get(body.0..body.1)?;
        let request = Request::new(head.method, target, head.version, headers, body);
        Some(remote.sign(request))
    }
}

struct Conn<'a> {
    wire: Wire<'a>,
    reader: &'a Reader<'a>,
    input: Input,
    config: Config,
    limits: Limits,
    /// The connection is over, but its client may still be sending. See
    /// [`linger`].
    linger: bool,
}

impl Conn<'_> {
    /// Read more bytes into `buf`, giving up at `deadline`, or after the
    /// keep-alive timeout if there is none.
    ///
    /// Responses held back are sent at the same time: both requests to
    /// the kernel then go out in one system call, and the task wakes once
    /// for the next request instead of once more for the write.
    async fn fill(&mut self, deadline: Option<Instant>) -> Result<(), ReadError> {
        self.input.compact();
        let mut buf = std::mem::take(&mut self.input.buf);
        if buf.is_empty() && buf.capacity() > KEEP_CAPACITY {
            buf = Vec::with_capacity(self.config.read_buffer_size);
        }
        if buf.capacity() - buf.len() < MIN_READ {
            buf.reserve(MIN_READ.max(buf.len()));
        }
        let wire = &mut self.wire;
        let stream = wire.stream;
        let keep_alive = self.config.keep_alive_timeout;

        let out = std::mem::take(&mut wire.out);
        // With nothing to send this ends at once.
        let mut writing = true;
        let write_deadline = wire.now + wire.write_timeout;
        // Polled first, so that it is also first in the kernel's queue.
        let mut write = pin!(stream.write_all(out));
        // On timeout the read is cancelled and kinetio frees the buffer once
        // the kernel lets go of it; the connection is closed either way.
        let mut read = pin!(self.reader.read(buf));
        let mut received = None;
        let (result, buf) = poll_fn(|cx| {
            if writing {
                if let Poll::Ready((result, out)) = write.as_mut().poll(cx) {
                    writing = false;
                    if !wire.written(&result, out) {
                        return Poll::Ready(Err(ReadError::Closed));
                    }
                }
            }
            if received.is_none() {
                if let Poll::Ready(done) = read.as_mut().poll(cx) {
                    received = Some(done);
                }
            }
            if writing {
                return poll_deadline(&mut wire.timer, write_deadline, cx)
                    .map(|()| Err(ReadError::Closed));
            }
            if let Some(done) = received.take() {
                return Poll::Ready(Ok(done));
            }
            let deadline = deadline.unwrap_or(wire.now + keep_alive);
            poll_deadline(&mut wire.timer, deadline, cx).map(|()| Err(ReadError::TimedOut))
        })
        .await?;
        self.wire.now = Instant::now();
        self.input.buf = buf;
        match result {
            Ok(n) if n > 0 => Ok(()),
            _ => Err(ReadError::Closed),
        }
    }

    /// Wait until the unread bytes start with a complete request head.
    /// Also returns when the whole request must have arrived, if any of
    /// it had to be waited for.
    async fn read_head(
        &mut self,
        index: &mut [HeaderIndex; MAX_HEADERS],
    ) -> Result<(Head, Option<Instant>), Stop> {
        // The body limit is for requests held in memory; whether this is
        // one is only known once the service has seen the head.
        let limits = Limits {
            max_body: usize::MAX,
            ..self.limits
        };
        // An idle connection waits for the keep-alive timeout; once a
        // request has started, the whole of it must arrive in time.
        let mut deadline = None;
        // Bytes already searched for the end of the head.
        let mut searched = 0usize;
        loop {
            let unread = self.input.unread();
            if !unread.is_empty() {
                // A head that trickles in is parsed once, when complete
                // (or too long), not again from the start for every piece.
                if searched == 0
                    || unread.len() >= limits.max_head
                    || find_head_end(unread, searched.saturating_sub(3)).is_some()
                {
                    if let Some(head) = parse_head(unread, index, &limits)? {
                        return Ok((head, deadline));
                    }
                }
                searched = unread.len();
                deadline.get_or_insert(self.wire.now + self.config.request_timeout);
            }
            match self.fill(deadline).await {
                Ok(()) => {}
                Err(ReadError::TimedOut) if deadline.is_some() => {
                    return Err(Stop::Reject(StatusCode::REQUEST_TIMEOUT))
                }
                Err(_) => return Err(Stop::Close),
            }
        }
    }

    /// Wait until the body described by `head` is in `buf`. Returns the
    /// body's range in the unread bytes and how many of them the request
    /// occupies.
    async fn read_body(
        &mut self,
        head: &Head,
        deadline: Option<Instant>,
    ) -> Result<((usize, usize), usize), Stop> {
        let start = head.head_len;
        let deadline = deadline.unwrap_or(self.wire.now + self.config.request_timeout);
        let complete = match head.framing {
            BodyFraming::None => return Ok(((start, start), start)),
            BodyFraming::Length(n) if n > self.limits.max_body => {
                return Err(Stop::Reject(StatusCode::PAYLOAD_TOO_LARGE));
            }
            BodyFraming::Length(n) => self.input.unread().len() >= start.saturating_add(n),
            BodyFraming::Chunked => false,
        };
        if head.expect_continue && !complete {
            // After any responses still held, which come first.
            self.wire.out.extend_from_slice(CONTINUE);
            self.wire.hold();
            if !self.wire.flush().await {
                return Err(Stop::Close);
            }
        }
        match head.framing {
            BodyFraming::None => Ok(((start, start), start)),
            BodyFraming::Length(n) => {
                let end = start.saturating_add(n);
                while self.input.unread().len() < end {
                    self.fill_body(deadline).await?;
                }
                Ok(((start, end), end))
            }
            BodyFraming::Chunked => {
                // The raw encoding may be larger than the decoded body;
                // bound it so tiny chunks cannot grow the buffer forever.
                let raw_limit = self.limits.max_body.saturating_mul(2).saturating_add(4096);
                let mut body = ChunkedBody::default();
                loop {
                    let from = self.input.start.saturating_add(start);
                    let raw = self.input.buf.get_mut(from..).unwrap_or(&mut []);
                    if let Some(done) = body.decode(raw, self.limits.max_body)? {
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
        self.fill(Some(deadline)).await.map_err(|e| match e {
            ReadError::TimedOut => Stop::Reject(StatusCode::REQUEST_TIMEOUT),
            ReadError::Closed => Stop::Close,
        })
    }

    /// End the connection, with a response if `stop` calls for one.
    async fn stop(&mut self, stop: Stop) {
        if let Stop::Reject(status) = stop {
            // Its body is empty, so there is none to send separately.
            let _ = self.wire.encode(Response::new(status), false, false);
        }
        if self.wire.flush().await && matches!(stop, Stop::Reject(_)) {
            linger(self.reader).await;
        }
    }

    /// Prepare to go on on another core with the request whose head starts
    /// the unread bytes.
    fn part(&mut self, mut to: Move) -> Move {
        self.input.compact();
        to.unread = std::mem::take(&mut self.input.buf);
        to.out = std::mem::take(&mut self.wire.out);
        to
    }

    /// Serve the request whose head starts the unread bytes as a stream.
    /// Nothing is left to send for those before it.
    /// Returns whether the connection can serve another request.
    async fn stream<S: Service>(
        &mut self,
        service: &S,
        head: &Head,
        index: &[HeaderIndex; MAX_HEADERS],
        remote: &Remote,
    ) -> bool {
        // The head stays where the request points into it; what follows
        // it moves to a buffer of its own that the body is read through.
        self.input.compact();
        let mut rest = pool::take();
        rest.extend_from_slice(self.input.buf.get(head.head_len..).unwrap_or(&[]));
        let mode = Mode {
            chunked: head.version == Version::Http11,
            head_only: head.method == Method::Head,
            keep_alive: head.keep_alive && !self.wire.state.draining.get(),
            upgrade: false,
            write_timeout: self.config.request_timeout,
        };
        let Some(request) = self.input.request(head, index, (0, 0), remote) else {
            return false;
        };
        let mode = Mode {
            upgrade: mode.chunked && request.header("upgrade").is_some(),
            ..mode
        };
        let after = crate::h1_stream::serve(
            self.reader,
            service,
            request,
            head.framing,
            head.expect_continue,
            rest,
            mode,
        )
        .await;
        self.wire.now = Instant::now();
        match after {
            After::Next(rest) if !self.wire.state.draining.get() => {
                self.input.buf.clear();
                self.input.buf.extend_from_slice(&rest);
                pool::give(rest);
                true
            }
            After::Linger => {
                self.linger = true;
                false
            }
            _ => false,
        }
    }
}

/// Run a handler that did not answer at once, sending the responses held
/// back for the requests before it meanwhile. `None` if that failed, or if
/// the client has gone.
async fn finish<F: Future>(
    mut handler: Pin<&mut F>,
    wire: &mut Wire<'_>,
    reader: &Reader<'_>,
) -> Option<F::Output> {
    let mut done = None;
    let mut sent = None;
    {
        let mut flush = pin!(wire.flush());
        poll_fn(|cx| {
            if done.is_none() {
                if let Poll::Ready(output) = handler.as_mut().poll(cx) {
                    done = Some(output);
                }
            }
            if sent.is_none() {
                if let Poll::Ready(ok) = flush.as_mut().poll(cx) {
                    sent = Some(ok);
                }
            }
            let over = match sent {
                None => false,
                Some(true) => done.is_some() || reader.client_has_gone(),
                Some(false) => true,
            };
            if over {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
    wire.now = Instant::now();
    done.filter(|_| sent == Some(true))
}

/// Let a client that was answered before it had sent all of its request
/// read the answer. Closing now would make the kernel reset the connection
/// when more of the request arrives, and the reset can destroy the answer
/// before the client has read it. So only the server's half is closed, and
/// what the client still sends is thrown away until it closes its own,
/// within limits.
async fn linger(reader: &Reader<'_>) {
    if reader.stream.finish().await.is_err() {
        return;
    }
    let discard = async {
        let mut buf = Vec::with_capacity(KEEP_CAPACITY);
        let mut thrown = 0usize;
        while thrown < LINGER_BYTES {
            buf.clear();
            let read = kinetio::time::timeout(LINGER_IDLE, reader.read(buf));
            match read.await {
                Ok((Ok(n), back)) if n > 0 => {
                    thrown = thrown.saturating_add(n);
                    buf = back;
                }
                _ => return,
            }
        }
    };
    let _ = kinetio::time::timeout(LINGER, discard).await;
}

/// What a connection brings from the core it was on before.
pub(crate) struct Arrival {
    /// Starts with the head of a request that is to be streamed.
    pub(crate) unread: Vec<u8>,
    /// An empty buffer.
    pub(crate) out: Vec<u8>,
    /// Counts that request.
    pub(crate) load: Load,
}

/// Serve one connection until it closes. If it has to go on on another core,
/// that is returned.
pub(crate) async fn serve<S: Service + 'static>(
    stream: &Io,
    peer: Option<SocketAddr>,
    service: Rc<S>,
    config: Config,
    state: Rc<CoreState>,
    arrival: Option<Arrival>,
    fresh: Option<Fresh>,
) -> Option<Move> {
    #[cfg_attr(not(feature = "tls"), allow(unused_mut))]
    let mut remote = Remote {
        addr: peer,
        tls: None,
    };
    #[cfg(feature = "tls")]
    if let Io::Tls(tls) = stream {
        match kinetio::time::timeout(config.handshake_timeout, tls.settle()).await {
            Ok(Ok(info)) => remote.tls = info,
            _ => return None,
        }
    }
    let reader = Reader::new(stream, config.read_buffer_size.max(MIN_READ));
    let mut watch = pin!(reader.watch());
    let mut requests = pin!(requests(
        &reader, remote, service, config, state, arrival, fresh
    ));
    poll_fn(|cx| reader.poll_beside(watch.as_mut(), requests.as_mut(), cx)).await
}

/// Answer the requests of one connection until it closes or moves.
async fn requests<S: Service + 'static>(
    reader: &Reader<'_>,
    remote: Remote,
    service: Rc<S>,
    config: Config,
    state: Rc<CoreState>,
    arrival: Option<Arrival>,
    mut fresh: Option<Fresh>,
) -> Option<Move> {
    let stream = reader.stream;
    let now = Instant::now();
    let since = arrival.as_ref().map(|_| now);
    let (buf, out, mut counted) = match arrival {
        Some(Arrival { unread, out, load }) => (unread, out, Some(load)),
        None => (
            Vec::with_capacity(config.read_buffer_size),
            Vec::with_capacity(WRITE_BUFFER),
            None,
        ),
    };
    let mut conn = Conn {
        wire: Wire {
            stream,
            out,
            held: false,
            timer: kinetio::time::sleep_until(now + config.keep_alive_timeout),
            now,
            write_timeout: config.request_timeout,
            state: state.clone(),
        },
        reader,
        input: Input { buf, start: 0 },
        config,
        limits: Limits {
            max_head: config.max_head_size,
            max_body: config.max_body_size,
        },
        linger: false,
    };
    // An HTTP/2 client that knows the server speaks HTTP/2 opens with a
    // fixed preface no HTTP/1 request can start with (RFC 9113 section
    // 3.3). Wait just long enough to tell the two apart.
    loop {
        let n = conn.input.buf.len().min(PREFACE.len());
        if conn.input.buf.get(..n) != PREFACE.get(..n) {
            break;
        }
        if n == PREFACE.len() {
            let buf = std::mem::take(&mut conn.input.buf);
            // Requests are on their way with the preface, and a client knows
            // which of them to send again.
            drop((conn, fresh));
            crate::h2::serve(stream, remote, service, config, state, buf).await;
            return None;
        }
        if conn.fill(None).await.is_err() {
            return None;
        }
    }

    let mut index = [HeaderIndex::default(); MAX_HEADERS];

    loop {
        // A request that came from another core is served all the same, and
        // so is the first one of a connection.
        if state.draining.get() && counted.is_none() && fresh.is_none() {
            conn.wire.flush().await;
            return None;
        }
        let (head, deadline) = match conn.read_head(&mut index).await {
            Ok(head) => head,
            Err(stop) => {
                conn.stop(stop).await;
                return None;
            }
        };
        let wants_stream = conn
            .input
            .request(&head, &index, (0, 0), &remote)
            .is_some_and(|request| service.is_stream(&request));
        let counted = counted.take();
        if wants_stream {
            let busy = Busy::new(&state);
            drop(fresh.take());
            let load = match counted {
                Some(load) => load,
                None => {
                    if !conn.wire.flush().await {
                        return None;
                    }
                    // A read that has started stays with this core.
                    if reader.is_quiet() {
                        if let Some(to) = Move::find(&state, stream, since, conn.wire.now) {
                            return Some(conn.part(to));
                        }
                    }
                    Load::new(&state)
                }
            };
            if conn.stream(&*service, &head, &index, &remote).await {
                continue;
            }
            // Throwing away what the client still sends is no load.
            drop((busy, load));
            if conn.linger {
                linger(reader).await;
            }
            return None;
        }
        let (body, consumed) = match conn.read_body(&head, deadline).await {
            Ok(body) => body,
            Err(stop) => {
                conn.stop(stop).await;
                return None;
            }
        };

        let busy = Busy::new(&state);
        drop(fresh.take());
        let (response, panicked) = match conn.input.request(&head, &index, body, &remote) {
            Some(request) => {
                let mut handler = pin!(call(&*service, request));
                match poll_fn(|cx| Poll::Ready(handler.as_mut().poll(cx))).await {
                    Poll::Ready(done) => done,
                    Poll::Pending => finish(handler, &mut conn.wire, reader).await?,
                }
            }
            // Unreachable: the parser only accepts ASCII targets.
            None => (Response::new(StatusCode::BAD_REQUEST), true),
        };

        // A panicking handler may have left shared state half-updated for
        // this connection, so the connection is not reused.
        let keep_alive = head.keep_alive && !panicked && !state.draining.get();
        let large = conn
            .wire
            .encode(response, head.method == Method::Head, keep_alive);
        drop(busy);
        // Otherwise the response is sent along with the next read, or
        // with the responses to requests that have already arrived.
        if !keep_alive || large.is_some() || conn.wire.out.len() >= MAX_PENDING {
            let _busy = Busy::new(&state);
            if !conn.wire.flush().await {
                return None;
            }
            if let Some(body) = large {
                if !conn.wire.send_body(body).await {
                    return None;
                }
            }
            if !keep_alive {
                return None;
            }
        }
        conn.input.start = conn.input.start.saturating_add(consumed);
    }
}

/// Run the service, turning a panic into `500 Internal Server Error`.
/// Returns the response and whether the service panicked.
pub(crate) async fn call<S: Service>(service: &S, request: Request<'_>) -> (Response, bool) {
    match catch(pin!(service.call(request))).await {
        Ok(response) => (response, false),
        Err(()) => (Response::new(StatusCode::INTERNAL_SERVER_ERROR), true),
    }
}

/// Run `future` to completion; `Err` if it panicked.
///
/// It is pinned by the caller. A function that takes a future by value and
/// pins it has room for it twice, and a handler's future is most of what a
/// request takes.
pub(crate) async fn catch<F: Future>(mut future: Pin<&mut F>) -> Result<F::Output, ()> {
    poll_fn(
        |cx| match catch_unwind(AssertUnwindSafe(|| future.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(_) => std::task::Poll::Ready(Err(())),
        },
    )
    .await
}

/// What the future of a function with seven parameters takes.
#[cfg(test)]
pub(crate) fn size_of_seven<A, B, C, D, E, F, G, H>(_: impl Fn(A, B, C, D, E, F, G) -> H) -> usize {
    size_of::<H>()
}

#[cfg(test)]
mod tests {
    use kinetio_http_service::stream::{BodyReader, ResponseWriter};

    use super::*;

    /// A service whose handlers keep `KEPT` bytes while they wait.
    struct Big;

    const KEPT: usize = 16 * 1024;

    async fn keep() {
        let kept = [0_u8; KEPT];
        std::future::pending::<()>().await;
        std::hint::black_box(&kept);
    }

    impl Service for Big {
        async fn call(&self, _: Request<'_>) -> Response {
            keep().await;
            Response::text("")
        }

        async fn call_stream(&self, _: Request<'_>, _: BodyReader, _: ResponseWriter) {
            keep().await;
        }
    }

    /// A handler's future is most of what a request takes, and every
    /// function on the way to it can easily have room for it twice.
    #[test]
    fn a_request_takes_room_for_its_handler_once() {
        fn size<A, B, F>(_: impl Fn(A, B) -> F) -> usize {
            size_of::<F>()
        }
        let sizes = [
            size(call::<Big>),
            size_of_seven(crate::h1_stream::serve::<Big>),
            crate::h2::size_of_a_stream::<Big>(),
            #[cfg(feature = "http3")]
            crate::h3::size_of_a_stream::<Big>(),
        ];
        for size in sizes {
            assert!((KEPT..KEPT * 3 / 2).contains(&size), "{sizes:?}");
        }
    }
}
