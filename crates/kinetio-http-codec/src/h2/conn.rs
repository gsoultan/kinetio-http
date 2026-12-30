//! The server side of one HTTP/2 connection as a sans-I/O state machine
//! (RFC 9113).
//!
//! Bytes from the peer go in through [`Connection::receive`]; complete
//! requests come out of [`Connection::poll_event`]; responses go in through
//! [`Connection::respond`]; bytes for the peer come out of
//! [`Connection::transmit`]. Time is a millisecond counter the caller
//! supplies, so nothing here reads a clock or touches a socket.

use std::collections::VecDeque;

use kinetio_http_core::{pool, Body, HeaderList, Queue, Response, StatusCode};

use super::frame::{
    self, flag, kind, setting, ErrorCode, FrameHeader, DEFAULT_MAX_FRAME, DEFAULT_WINDOW,
    HEADER_LEN, MAX_WINDOW, PREFACE,
};
use super::hpack::{Decoder, IndexingEncoder};
use crate::date::DATE_LEN;
use crate::request::{FieldParser, Parsed, RequestBuf};

/// The connection-level receive window kept open for the peer.
const CONN_WINDOW: i64 = 1 << 20;

/// `transmit` stops adding DATA once this much is queued for one write.
const SEND_TARGET: usize = 64 * 1024;

/// Most bytes of control frames (acknowledgements, resets, window updates)
/// that may queue up between two `transmit` calls. A peer that makes the
/// server produce them faster than it reads them is cut off.
const MAX_CONTROL_BACKLOG: usize = 128 * 1024;

/// Most consecutive empty CONTINUATION frames tolerated.
const MAX_EMPTY_CONTINUATIONS: u32 = 8;

/// Fewest requests that may start at once, however few streams the peer may
/// have open. See [`Starts`].
const MIN_STARTS: u64 = 100;

/// Most recently reset stream ids that are remembered, so frames the peer
/// sent before it saw the reset are ignored instead of treated as errors.
/// As many as the peer may have streams open are enough, since it can still
/// be sending on no more than those.
const MAX_RESET_RING: usize = 4096;

/// The dynamic table size advertised by default (and never changed here).
const HEADER_TABLE_SIZE: usize = 4096;

/// How many requests may start now.
///
/// A peer can reset a request the moment it has started and send the next:
/// that costs it nothing, leaves the server with the work, and gets round
/// the limit on open streams ("rapid reset", CVE-2023-44487). Closing the
/// connection would end that, but also the requests of everybody else when
/// the peer is a proxy that sends all its visitors' requests over one
/// connection. So every start takes one from a store that an answer adds two
/// to, and time as many a second as the peer may have streams open. A peer
/// that waits for its answers never runs out. For one that doesn't,
/// requests wait their turn: about a second at most, and at no cost if they
/// are reset before it comes.
struct Starts {
    /// What is left, in thousandths of a start, so that time adds a whole
    /// number of them every millisecond.
    left: u64,
    /// The most starts the store holds, and what a second adds.
    most: u64,
    /// The time up to which time has been added.
    at: u64,
}

impl Starts {
    const ONE: u64 = 1000;

    fn new(config: &Config, now: u64) -> Starts {
        let most = u64::from(config.max_concurrent_streams).max(MIN_STARTS);
        Starts {
            left: most * Self::ONE,
            most,
            at: now,
        }
    }

    fn add(&mut self, amount: u64) {
        self.left = self.left.saturating_add(amount).min(self.most * Self::ONE);
    }

    /// Add what the time since the last call has earned.
    fn pass(&mut self, now: u64) {
        if let Some(passed) = now.checked_sub(self.at) {
            self.at = now;
            self.add(passed.saturating_mul(self.most));
        }
    }

    /// Take one, if there is one.
    fn take(&mut self) -> bool {
        match self.left.checked_sub(Self::ONE) {
            Some(left) => {
                self.left = left;
                true
            }
            None => false,
        }
    }

    /// A request that had started was not wasted.
    fn answered(&mut self) {
        self.add(2 * Self::ONE);
    }

    /// When time alone will have added enough for the next start.
    fn next(&self) -> u64 {
        let missing = Self::ONE.saturating_sub(self.left);
        self.at.saturating_add(missing.div_ceil(self.most))
    }
}

/// Limits and timeouts for a [`Connection`].
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Most requests in progress at once. More are refused, and the client
    /// retries them.
    pub max_concurrent_streams: u32,
    /// Most bytes of request headers, counted as HPACK does (name plus
    /// value plus 32 per field).
    pub max_header_list: usize,
    /// Most bytes in a request body.
    pub max_body: usize,
    /// How long one request may take to arrive, in milliseconds.
    pub request_timeout_ms: u64,
    /// How long the connection may sit with no requests, in milliseconds.
    pub idle_timeout_ms: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_concurrent_streams: 100,
            max_header_list: 16 * 1024,
            max_body: 1024 * 1024,
            request_timeout_ms: 30_000,
            idle_timeout_ms: 75_000,
        }
    }
}

/// Something the connection needs its driver to act on.
///
/// A request usually comes with the bytes that complete it. When the peer
/// keeps resetting requests before they are answered, the next ones are
/// held back for up to about a second, and come out after
/// [`Connection::handle_timeout`] or after an answer.
#[derive(Debug)]
pub enum Event {
    /// A complete request. Answer it with [`Connection::respond`].
    Request(RequestBuf),
    /// The head of a request the driver chose to handle as a stream. Its
    /// body arrives through [`Event::Data`] and [`Event::End`]; answer it
    /// with [`Connection::send_head`], [`Connection::send_data`] and
    /// [`Connection::finish`].
    Open(RequestBuf),
    /// More body bytes are waiting in [`Connection::read`] for this stream.
    Data(u32),
    /// The peer finished sending the body of this stream.
    End(u32),
    /// The stream of a request handed out earlier was reset; its response
    /// is no longer wanted and nothing more will arrive on it.
    Reset(u32),
}

struct Outgoing {
    body: Body,
    sent: usize,
}

/// How a streamed response ends.
// Boxing the trailers would cost an allocation per response.
#[allow(clippy::large_enum_variant)]
enum Finish {
    /// It has not been finished yet.
    Open,
    /// With the last body byte.
    End,
    /// With these trailers, after the last body byte.
    Trailers(HeaderList),
}

struct Stream {
    id: u32,
    /// Handled as a stream: body bytes are passed on as they arrive and
    /// the response is sent in pieces.
    streaming: bool,
    /// Body bytes of a streamed request not yet taken by the driver.
    inbox: Vec<u8>,
    /// Bytes the application consumed, not yet returned to the peer's
    /// flow-control window.
    unreleased: i64,
    /// Body bytes of a streamed response not yet framed.
    queue: Queue,
    finish: Finish,
    /// The application has said everything it will on this stream.
    closed_local: bool,
    /// The request while it is still arriving, or waits for its start.
    req: Option<RequestBuf>,
    /// The peer has not finished sending the request.
    recv_open: bool,
    /// The request was handed out as an [`Event::Request`] or an
    /// [`Event::Open`].
    delivered: bool,
    /// The request was rejected here; the rest of it is thrown away.
    discard: bool,
    /// A response has been started.
    responded: bool,
    /// When the request started arriving.
    started: u64,
    recv_window: i64,
    send_window: i64,
    content_length: Option<u64>,
    received: u64,
    out: Option<Outgoing>,
    /// Some of the response went out in the `transmit` that is running.
    moved: bool,
    /// Since when the peer has left no room for the rest of the response.
    stalled_since: Option<u64>,
}

impl Stream {
    /// Whether body bytes of the response are ready to be sent.
    fn has_body(&self) -> bool {
        self.out.is_some() || !self.queue.is_empty()
    }

    /// Since when the peer has left no room for the rest of this response,
    /// if it still leaves none.
    fn stalled(&self) -> Option<u64> {
        self.stalled_since.filter(|_| self.send_window <= 0)
    }
}

/// What to do with the header block being received.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// It opens a request.
    New,
    /// It ends a request body.
    Trailers,
    /// Its stream is gone or refused; decode it only to keep HPACK in sync.
    Discard,
}

/// The server side of an HTTP/2 connection.
pub struct Connection {
    config: Config,
    now: u64,
    date: [u8; DATE_LEN],

    preface_done: bool,
    settings_seen: bool,
    /// GOAWAY sent or received: no new streams, finish the open ones.
    closing: bool,
    /// A fatal error or timeout: flush `out`, then close.
    dead: bool,

    decoder: Decoder,
    /// Encodes response heads and trailers; carries the dynamic table.
    encoder: IndexingEncoder,

    streams: Vec<Stream>,
    /// Highest stream id the peer has opened.
    highest: u32,
    /// Streams reset here last; it grows to `remembered` ids and then the
    /// oldest makes way.
    reset_ring: Vec<u32>,
    reset_cursor: usize,
    remembered: usize,
    starts: Starts,
    /// Streams whose request waits for its start, in the order they came.
    waiting: VecDeque<u32>,
    /// The stream whose turn to send it is, as a place in `streams`.
    turn: usize,
    idle_since: u64,
    /// Since when the peer has left no room for anybody's response.
    stalled_since: Option<u64>,

    /// The header block in progress, when it spans CONTINUATION frames.
    in_block: bool,
    block: Vec<u8>,
    block_kind: BlockKind,
    block_stream: u32,
    block_end_stream: bool,
    block_started: u64,
    empty_continuations: u32,

    initial_window: i64,
    conn_recv_window: i64,
    conn_unacked: i64,
    conn_send_window: i64,
    peer_initial_window: i64,
    peer_max_frame: usize,

    /// Frames waiting for `transmit`: control frames and response heads.
    out: Vec<u8>,
    control_backlog: usize,
    events: VecDeque<Event>,
    pool: Vec<RequestBuf>,
    hbuf: Vec<u8>,
    scratch: Vec<u8>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("streams", &self.streams.len())
            .field("highest", &self.highest)
            .field("closing", &self.closing)
            .field("dead", &self.dead)
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// A connection that has received nothing yet. Its SETTINGS frame is
    /// already queued for [`Connection::transmit`].
    #[must_use]
    pub fn new(config: Config, now: u64) -> Connection {
        let initial_window = (config.max_body as i64).clamp(DEFAULT_WINDOW, MAX_WINDOW);
        let mut out = Vec::with_capacity(1024);
        frame::write_settings(
            &mut out,
            &[
                (
                    setting::MAX_CONCURRENT_STREAMS,
                    config.max_concurrent_streams,
                ),
                (setting::INITIAL_WINDOW_SIZE, initial_window as u32),
                (
                    setting::MAX_HEADER_LIST_SIZE,
                    u32::try_from(config.max_header_list).unwrap_or(u32::MAX),
                ),
            ],
        );
        frame::write_window_update(&mut out, 0, (CONN_WINDOW - DEFAULT_WINDOW) as u32);
        Connection {
            config,
            now,
            date: *b"Thu, 01 Jan 1970 00:00:00 GMT",
            preface_done: false,
            settings_seen: false,
            closing: false,
            dead: false,
            decoder: Decoder::new(HEADER_TABLE_SIZE),
            encoder: IndexingEncoder::new(),
            streams: Vec::new(),
            highest: 0,
            reset_ring: Vec::new(),
            reset_cursor: 0,
            remembered: usize::try_from(config.max_concurrent_streams)
                .map_or(MAX_RESET_RING, |n| n.clamp(1, MAX_RESET_RING)),
            starts: Starts::new(&config, now),
            waiting: VecDeque::new(),
            turn: 0,
            idle_since: now,
            stalled_since: None,
            in_block: false,
            block: Vec::new(),
            block_kind: BlockKind::Discard,
            block_stream: 0,
            block_end_stream: false,
            block_started: now,
            empty_continuations: 0,
            initial_window,
            conn_recv_window: CONN_WINDOW,
            conn_unacked: 0,
            conn_send_window: DEFAULT_WINDOW,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
            out,
            control_backlog: 0,
            events: VecDeque::new(),
            pool: Vec::new(),
            hbuf: Vec::new(),
            scratch: Vec::new(),
        }
    }

    /// Set the value of the `date` header for responses written from now on.
    pub fn set_date(&mut self, date: &[u8; DATE_LEN]) {
        self.date = *date;
    }

    /// Feed bytes from the peer. Returns how many were used; the caller
    /// keeps the rest (an incomplete frame) and passes it again, with more
    /// bytes after it.
    pub fn receive(&mut self, data: &[u8], now: u64) -> usize {
        self.receive_with(data, now, &mut |_| false)
    }

    /// Like [`Connection::receive`], with a say in how each request is
    /// handled: when `streamed` returns true for a request's head, the
    /// request is announced at once with [`Event::Open`] and its body is
    /// passed on as it arrives, without a size limit, instead of being
    /// collected into an [`Event::Request`].
    pub fn receive_with(
        &mut self,
        data: &[u8],
        now: u64,
        streamed: &mut dyn FnMut(&RequestBuf) -> bool,
    ) -> usize {
        self.now = now;
        self.start_waiting();
        let mut pos = 0;
        if !self.preface_done {
            let Some(start) = data.first_chunk::<24>() else {
                if !PREFACE.starts_with(data) {
                    self.fail(ErrorCode::Protocol);
                    return data.len();
                }
                return 0;
            };
            if start != PREFACE {
                self.fail(ErrorCode::Protocol);
                return data.len();
            }
            self.preface_done = true;
            pos = PREFACE.len();
        }
        while !self.dead {
            let rest = data.get(pos..).unwrap_or(&[]);
            let Some(header) = FrameHeader::parse(rest) else {
                break;
            };
            if header.len > DEFAULT_MAX_FRAME {
                self.fail(ErrorCode::FrameSize);
                break;
            }
            let Some(payload) = rest.get(HEADER_LEN..HEADER_LEN + header.len) else {
                break;
            };
            pos += HEADER_LEN + header.len;
            self.on_frame(header, payload, streamed);
            if self.control_backlog > MAX_CONTROL_BACKLOG {
                self.fail(ErrorCode::EnhanceYourCalm);
            }
        }
        if self.dead {
            data.len()
        } else {
            pos
        }
    }

    /// The next request or reset, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Whether [`Connection::poll_event`] has something to give. Besides
    /// bytes from the peer, a timeout or an answer can bring events too: a
    /// request may have waited for its start (see [`Event`]).
    #[must_use]
    pub fn has_events(&self) -> bool {
        !self.events.is_empty()
    }

    /// Return a request's buffers for reuse.
    pub fn recycle(&mut self, mut req: RequestBuf) {
        if self.pool.len() < 32 && req.is_reusable() {
            req.clear();
            self.pool.push(req);
        }
    }

    /// Answer the request on `stream`. Does nothing if the stream has been
    /// reset since. With `head_only` (a HEAD request) the body is not sent.
    pub fn respond(&mut self, stream: u32, response: Response, head_only: bool, now: u64) {
        self.now = now;
        if self.dead {
            return;
        }
        let Some(idx) = self.find(stream) else {
            return;
        };
        let (status, headers, body) = response.into_parts();
        let content_length = (!status.is_bodyless()).then_some(body.len());
        let send_body = !head_only && !status.is_bodyless() && !body.is_empty();
        self.write_head(stream, status, &headers, content_length, !send_body);
        self.answered(idx);
        if let Some(s) = self.streams.get_mut(idx) {
            s.closed_local = true;
            if send_body {
                s.out = Some(Outgoing { body, sent: 0 });
                return;
            }
        }
        self.finish_send(idx);
    }

    /// Move everything ready to be written into `out`: queued control
    /// frames and response heads, then as much response body as flow
    /// control allows, up to roughly 64 KiB.
    pub fn transmit(&mut self, out: &mut Vec<u8>, now: u64) {
        self.now = now;
        if out.is_empty() {
            std::mem::swap(out, &mut self.out);
        } else {
            out.append(&mut self.out);
        }
        self.control_backlog = 0;
        if self.dead {
            return;
        }
        let mut sent_data = false;
        // Every stream gets its turn, going on where the last call stopped:
        // starting over would let a few large responses use up every call
        // and keep the others waiting until they are through.
        let mut passed = 0;
        while passed < self.streams.len() && out.len() < SEND_TARGET && self.conn_send_window > 0 {
            if self.turn >= self.streams.len() {
                self.turn = 0;
            }
            let Some(s) = self.streams.get_mut(self.turn) else {
                break;
            };
            let (rest, ends) = if let Some(o) = &s.out {
                (o.body.as_bytes().get(o.sent..).unwrap_or(&[]), true)
            } else {
                (s.queue.bytes(), matches!(s.finish, Finish::End))
            };
            let allowed = s.send_window.min(self.conn_send_window).max(0) as usize;
            let n = rest.len().min(self.peer_max_frame).min(allowed);
            if n == 0 {
                self.turn += 1;
                passed += 1;
                continue;
            }
            let drained = n == rest.len();
            let last = drained && ends;
            let flags = if last { flag::END_STREAM } else { 0 };
            frame::write_header(out, n, kind::DATA, flags, s.id);
            out.extend_from_slice(rest.get(..n).unwrap_or(&[]));
            if let Some(o) = &mut s.out {
                o.sent += n;
            } else {
                s.queue.consume(n);
            }
            s.send_window -= n as i64;
            s.moved = true;
            self.conn_send_window -= n as i64;
            passed = 0;
            sent_data = true;
            if last {
                // Removes the stream; the one put into its place is next.
                self.finish_send(self.turn);
            } else if drained && matches!(s.finish, Finish::Trailers(_)) {
                let id = s.id;
                if let Finish::Trailers(trailers) = std::mem::replace(&mut s.finish, Finish::Open) {
                    self.write_block(id, None, &trailers, None, true);
                }
                self.finish_send(self.turn);
            } else {
                self.turn += 1;
            }
        }
        // Resets written by `finish_send` while sending.
        out.append(&mut self.out);

        let mut waiting = false;
        for s in &mut self.streams {
            let moved = std::mem::take(&mut s.moved);
            waiting |= s.has_body();
            if moved || !s.has_body() || s.send_window > 0 {
                s.stalled_since = None;
            } else {
                s.stalled_since.get_or_insert(now);
            }
        }
        if waiting && !sent_data && self.conn_send_window <= 0 {
            self.stalled_since.get_or_insert(now);
        } else {
            self.stalled_since = None;
        }
    }

    /// Take the body bytes that have arrived on a streamed request,
    /// appending them to `into`.
    pub fn read(&mut self, stream: u32, into: &mut Vec<u8>) {
        if let Some(s) = self.find(stream).and_then(|i| self.streams.get_mut(i)) {
            if into.is_empty() && into.capacity() <= s.inbox.capacity() {
                // Hand over the whole buffer instead of copying it.
                std::mem::swap(into, &mut s.inbox);
            } else {
                into.append(&mut s.inbox);
            }
            pool::trim(&mut s.inbox);
        }
    }

    /// Tell the peer the application has consumed `n` body bytes of a
    /// streamed request, letting it send that many more.
    pub fn release(&mut self, stream: u32, n: usize) {
        let threshold = self.initial_window / 2;
        let Some(s) = self.find(stream).and_then(|i| self.streams.get_mut(i)) else {
            return;
        };
        s.unreleased += n as i64;
        if s.recv_open && s.unreleased >= threshold {
            let credit = s.unreleased;
            s.unreleased = 0;
            s.recv_window += credit;
            self.control(|out| frame::write_window_update(out, stream, credit as u32));
        }
    }

    /// Start a streamed response. With `end_stream` the head is the whole
    /// response.
    pub fn send_head(
        &mut self,
        stream: u32,
        status: StatusCode,
        headers: &HeaderList,
        end_stream: bool,
        now: u64,
    ) {
        self.now = now;
        let Some(idx) = self.find(stream) else {
            return;
        };
        if self.dead || self.streams.get(idx).is_some_and(|s| s.responded) {
            return;
        }
        self.write_block(stream, Some(status), headers, None, end_stream);
        self.answered(idx);
        if let Some(s) = self.streams.get_mut(idx) {
            s.closed_local = end_stream;
        }
        if end_stream {
            self.finish_send(idx);
        }
    }

    /// Queue body bytes of a streamed response, emptying `data`. Returns
    /// false, leaving `data` alone, if the stream is gone or finished.
    pub fn send_data(&mut self, stream: u32, data: &mut Vec<u8>) -> bool {
        let Some(s) = self.find(stream).and_then(|i| self.streams.get_mut(i)) else {
            return false;
        };
        if s.closed_local || !s.responded {
            return false;
        }
        s.queue.append(data);
        true
    }

    /// Bytes of a streamed response queued and not yet framed, or `None`
    /// if the stream is gone. Drivers hold data back while this is large.
    #[must_use]
    pub fn buffered(&self, stream: u32) -> Option<usize> {
        self.find(stream)
            .and_then(|i| self.streams.get(i))
            .map(|s| s.queue.len())
    }

    /// End a streamed response, with `trailers` if given, once the body
    /// bytes queued so far have been sent.
    pub fn finish(&mut self, stream: u32, trailers: Option<HeaderList>, now: u64) {
        self.now = now;
        let Some(idx) = self.find(stream) else {
            return;
        };
        let Some(s) = self.streams.get_mut(idx) else {
            return;
        };
        if s.closed_local || !s.responded {
            return;
        }
        s.closed_local = true;
        if !s.queue.is_empty() {
            s.finish = trailers.map_or(Finish::End, Finish::Trailers);
            return;
        }
        match trailers {
            Some(trailers) => self.write_block(stream, None, &trailers, None, true),
            None => frame::write_header(&mut self.out, 0, kind::DATA, flag::END_STREAM, stream),
        }
        self.finish_send(idx);
    }

    /// Abandon a stream from the application's side with `code`.
    pub fn cancel(&mut self, stream: u32, code: ErrorCode) {
        if let Some(idx) = self.find(stream) {
            if self.streams.get(idx).is_some_and(|s| !s.responded) {
                // As good as an answer: the peer waited for one.
                self.answered(idx);
            }
            self.reset(stream, code);
            self.remove(idx, false);
        }
    }

    /// Stop accepting requests and finish the ones in progress, after
    /// which [`Connection::is_finished`] turns true.
    pub fn go_away(&mut self) {
        if !self.closing && !self.dead {
            self.closing = true;
            frame::write_goaway(&mut self.out, self.highest, ErrorCode::NoError);
        }
    }

    /// Whether the connection should be closed once everything
    /// [`Connection::transmit`] returns has been written.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.dead || (self.closing && self.streams.is_empty() && !self.in_block)
    }

    /// Number of requests in progress.
    #[must_use]
    pub fn active(&self) -> usize {
        self.streams.len()
    }

    /// The time at which [`Connection::handle_timeout`] next needs to run,
    /// if the state does not change first.
    #[must_use]
    pub fn deadline(&self) -> Option<u64> {
        if self.dead {
            return None;
        }
        let request = self.config.request_timeout_ms;
        let mut deadline: Option<u64> = None;
        let mut consider = |t: u64| deadline = Some(deadline.map_or(t, |d| d.min(t)));
        if self.streams.is_empty() && !self.in_block {
            consider(self.idle_since.saturating_add(self.config.idle_timeout_ms));
        }
        if self.in_block {
            consider(self.block_started.saturating_add(request));
        }
        if let Some(since) = self.stalled() {
            consider(since.saturating_add(request));
        }
        if !self.waiting.is_empty() {
            consider(self.starts.next());
        }
        for s in &self.streams {
            if s.recv_open && !s.discard && !s.streaming {
                consider(s.started.saturating_add(request));
            }
            if let Some(since) = s.stalled() {
                consider(since.saturating_add(request));
            }
        }
        deadline
    }

    /// Act on every deadline that has passed at `now`: close an idle or
    /// stalled connection, reset a stream whose reader has stalled, answer
    /// `408` to requests that took too long, start those that waited.
    pub fn handle_timeout(&mut self, now: u64) {
        self.now = now;
        if self.dead {
            return;
        }
        let request = self.config.request_timeout_ms;
        let idle = self.streams.is_empty()
            && !self.in_block
            && now >= self.idle_since.saturating_add(self.config.idle_timeout_ms);
        let late = |since: u64| now >= since.saturating_add(request);
        if idle || self.stalled().is_some_and(late) {
            self.fail(ErrorCode::NoError);
            return;
        }
        if self.in_block && late(self.block_started) {
            self.fail(ErrorCode::EnhanceYourCalm);
            return;
        }
        self.start_waiting();
        let mut i = 0;
        while let Some(s) = self.streams.get(i) {
            let id = s.id;
            if s.stalled().is_some_and(late) {
                // Whoever reads this response has stopped. The others on
                // the connection may be somebody else's, behind a proxy.
                self.stream_error(id, ErrorCode::Cancel);
                continue;
            }
            if s.recv_open && !s.discard && !s.streaming && late(s.started) {
                self.reject(id, StatusCode::REQUEST_TIMEOUT);
            }
            // A rejected stream stays in place until its response is sent.
            if self.streams.get(i).is_some_and(|s| s.id == id) {
                i += 1;
            }
        }
    }

    // ----- receiving ----------------------------------------------------

    fn on_frame(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        streamed: &mut dyn FnMut(&RequestBuf) -> bool,
    ) {
        if !self.settings_seen && (h.kind != kind::SETTINGS || h.has(flag::ACK)) {
            return self.fail(ErrorCode::Protocol);
        }
        if self.in_block && (h.kind != kind::CONTINUATION || h.stream != self.block_stream) {
            return self.fail(ErrorCode::Protocol);
        }
        match h.kind {
            kind::DATA => self.on_data(h, payload),
            kind::HEADERS => self.on_headers(h, payload, streamed),
            kind::PRIORITY => {
                if h.stream == 0 {
                    self.fail(ErrorCode::Protocol);
                } else if payload.len() != 5 {
                    self.stream_error(h.stream, ErrorCode::FrameSize);
                }
            }
            kind::RST_STREAM => self.on_rst_stream(h, payload),
            kind::SETTINGS => self.on_settings(h, payload),
            kind::PUSH_PROMISE => self.fail(ErrorCode::Protocol),
            kind::PING => {
                if h.stream != 0 {
                    self.fail(ErrorCode::Protocol);
                } else if let Ok(data) = <&[u8; 8]>::try_from(payload) {
                    if !h.has(flag::ACK) {
                        self.control(|out| frame::write_ping_ack(out, data));
                    }
                } else {
                    self.fail(ErrorCode::FrameSize);
                }
            }
            kind::GOAWAY => {
                if h.stream != 0 {
                    self.fail(ErrorCode::Protocol);
                } else if payload.len() < 8 {
                    self.fail(ErrorCode::FrameSize);
                } else {
                    self.go_away();
                }
            }
            kind::WINDOW_UPDATE => self.on_window_update(h, payload),
            kind::CONTINUATION => self.on_continuation(h, payload, streamed),
            // Unknown frame types are ignored (RFC 9113 section 4.1).
            _ => {}
        }
    }

    fn on_settings(&mut self, h: FrameHeader, payload: &[u8]) {
        if h.stream != 0 {
            return self.fail(ErrorCode::Protocol);
        }
        if h.has(flag::ACK) {
            if !payload.is_empty() {
                self.fail(ErrorCode::FrameSize);
            }
            return;
        }
        if payload.len() % 6 != 0 {
            return self.fail(ErrorCode::FrameSize);
        }
        for entry in payload.chunks_exact(6) {
            let &[i0, i1, v0, v1, v2, v3] = entry else {
                continue;
            };
            let value = u32::from_be_bytes([v0, v1, v2, v3]);
            match u16::from_be_bytes([i0, i1]) {
                setting::ENABLE_PUSH if value > 1 => return self.fail(ErrorCode::Protocol),
                setting::INITIAL_WINDOW_SIZE => {
                    let value = i64::from(value);
                    if value > MAX_WINDOW {
                        return self.fail(ErrorCode::FlowControl);
                    }
                    let delta = value - self.peer_initial_window;
                    self.peer_initial_window = value;
                    let mut overflow = false;
                    for s in &mut self.streams {
                        s.send_window += delta;
                        overflow |= s.send_window > MAX_WINDOW;
                    }
                    if overflow {
                        return self.fail(ErrorCode::FlowControl);
                    }
                }
                setting::MAX_FRAME_SIZE => {
                    if !(DEFAULT_MAX_FRAME as u32..=0x00ff_ffff).contains(&value) {
                        return self.fail(ErrorCode::Protocol);
                    }
                    self.peer_max_frame = value as usize;
                }
                setting::HEADER_TABLE_SIZE => {
                    self.encoder
                        .set_limit(usize::try_from(value).unwrap_or(usize::MAX));
                }
                // Unknown settings are ignored.
                _ => {}
            }
        }
        self.settings_seen = true;
        self.control(frame::write_settings_ack);
    }

    fn on_window_update(&mut self, h: FrameHeader, payload: &[u8]) {
        let Ok(bytes) = <[u8; 4]>::try_from(payload) else {
            return self.fail(ErrorCode::FrameSize);
        };
        let increment = i64::from(u32::from_be_bytes(bytes) & 0x7fff_ffff);
        if h.stream == 0 {
            if increment == 0 {
                return self.fail(ErrorCode::Protocol);
            }
            self.conn_send_window += increment;
            if self.conn_send_window > MAX_WINDOW {
                self.fail(ErrorCode::FlowControl);
            }
            return;
        }
        if self.is_idle(h.stream) {
            return self.fail(ErrorCode::Protocol);
        }
        let Some(s) = self.find(h.stream).and_then(|i| self.streams.get_mut(i)) else {
            return;
        };
        if increment == 0 {
            return self.stream_error(h.stream, ErrorCode::Protocol);
        }
        s.send_window += increment;
        if s.send_window > MAX_WINDOW {
            self.stream_error(h.stream, ErrorCode::FlowControl);
        }
    }

    fn on_rst_stream(&mut self, h: FrameHeader, payload: &[u8]) {
        if h.stream == 0 || self.is_idle(h.stream) {
            return self.fail(ErrorCode::Protocol);
        }
        if payload.len() != 4 {
            return self.fail(ErrorCode::FrameSize);
        }
        if let Some(idx) = self.find(h.stream) {
            self.remove(idx, true);
        }
    }

    fn on_data(&mut self, h: FrameHeader, payload: &[u8]) {
        if h.stream == 0 || h.stream % 2 == 0 || self.is_idle(h.stream) {
            return self.fail(ErrorCode::Protocol);
        }
        // The whole payload, padding included, counts against flow control,
        // whatever happens to the stream.
        let len = payload.len() as i64;
        self.conn_recv_window -= len;
        if self.conn_recv_window < 0 {
            return self.fail(ErrorCode::FlowControl);
        }
        self.conn_unacked += len;
        if self.conn_unacked >= CONN_WINDOW / 2 {
            let credit = self.conn_unacked;
            self.conn_unacked = 0;
            self.conn_recv_window += credit;
            self.control(|out| frame::write_window_update(out, 0, credit as u32));
        }
        let data = if h.has(flag::PADDED) {
            let Some((&pad, rest)) = payload.split_first() else {
                return self.fail(ErrorCode::FrameSize);
            };
            let Some(data) = rest.len().checked_sub(usize::from(pad)) else {
                return self.fail(ErrorCode::Protocol);
            };
            rest.get(..data).unwrap_or(&[])
        } else {
            payload
        };
        let end_stream = h.has(flag::END_STREAM);

        let id = h.stream;
        let max_body = self.config.max_body as u64;
        let Some(s) = self.find(id).and_then(|i| self.streams.get_mut(i)) else {
            if !self.is_ignored(id) {
                self.reset(id, ErrorCode::StreamClosed);
            }
            return;
        };
        if !s.recv_open {
            return self.stream_error(id, ErrorCode::StreamClosed);
        }
        s.recv_window -= len;
        if s.recv_window < 0 {
            return self.stream_error(id, ErrorCode::FlowControl);
        }
        if !s.discard {
            s.received += data.len() as u64;
            if s.content_length.is_some_and(|n| s.received > n) {
                return self.stream_error(id, ErrorCode::Protocol);
            }
            if s.received > max_body && !s.streaming {
                self.reject(id, StatusCode::PAYLOAD_TOO_LARGE);
            } else {
                if s.streaming {
                    if !data.is_empty() {
                        if s.inbox.capacity() == 0 {
                            s.inbox = pool::take();
                        }
                        s.inbox.extend_from_slice(data);
                        if s.delivered {
                            self.events.push_back(Event::Data(id));
                        }
                    }
                } else if let Some(req) = &mut s.req {
                    req.body.extend_from_slice(data);
                }
                // Padding is not kept, so its share of the window is
                // returned at once; body bytes never are, since the window
                // covers the largest body allowed.
                let padding = len - data.len() as i64;
                if padding > 0 && !end_stream {
                    s.recv_window += padding;
                    self.control(|out| frame::write_window_update(out, id, padding as u32));
                }
            }
        }
        if end_stream {
            self.end_request(id);
        }
    }

    fn on_headers(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        streamed: &mut dyn FnMut(&RequestBuf) -> bool,
    ) {
        let id = h.stream;
        if id == 0 || id % 2 == 0 {
            return self.fail(ErrorCode::Protocol);
        }
        let mut fragment = payload;
        let mut padding = 0;
        if h.has(flag::PADDED) {
            let Some((&pad, rest)) = fragment.split_first() else {
                return self.fail(ErrorCode::FrameSize);
            };
            padding = usize::from(pad);
            fragment = rest;
        }
        if h.has(flag::PRIORITY) {
            // Stream priorities are deprecated and ignored.
            let Some(rest) = fragment.get(5..) else {
                return self.fail(ErrorCode::FrameSize);
            };
            fragment = rest;
        }
        let Some(len) = fragment.len().checked_sub(padding) else {
            return self.fail(ErrorCode::Protocol);
        };
        let fragment = fragment.get(..len).unwrap_or(&[]);
        let end_stream = h.has(flag::END_STREAM);

        let block_kind = if let Some(idx) = self.find(id) {
            let recv_open = self.streams.get(idx).is_some_and(|s| s.recv_open);
            if recv_open && end_stream {
                BlockKind::Trailers
            } else {
                // Trailers must end the stream; headers after the end of
                // the request are an error.
                self.stream_error(
                    id,
                    if recv_open {
                        ErrorCode::Protocol
                    } else {
                        ErrorCode::StreamClosed
                    },
                );
                BlockKind::Discard
            }
        } else if id <= self.highest {
            if !self.is_ignored(id) {
                return self.fail(ErrorCode::StreamClosed);
            }
            BlockKind::Discard
        } else {
            self.highest = id;
            if self.closing {
                BlockKind::Discard
            } else if self.streams.len() >= self.config.max_concurrent_streams as usize {
                self.reset(id, ErrorCode::RefusedStream);
                BlockKind::Discard
            } else {
                BlockKind::New
            }
        };
        self.block_kind = block_kind;
        self.block_stream = id;
        self.block_end_stream = end_stream;
        if h.has(flag::END_HEADERS) {
            self.headers_complete(fragment, streamed);
        } else {
            self.block.clear();
            self.block.extend_from_slice(fragment);
            self.in_block = true;
            self.block_started = self.now;
            self.empty_continuations = 0;
        }
    }

    fn on_continuation(
        &mut self,
        h: FrameHeader,
        payload: &[u8],
        streamed: &mut dyn FnMut(&RequestBuf) -> bool,
    ) {
        if !self.in_block {
            return self.fail(ErrorCode::Protocol);
        }
        if payload.is_empty() && !h.has(flag::END_HEADERS) {
            self.empty_continuations += 1;
            if self.empty_continuations > MAX_EMPTY_CONTINUATIONS {
                return self.fail(ErrorCode::EnhanceYourCalm);
            }
        }
        // The compressed block is kept whole so HPACK stays in sync, which
        // puts a hard cap on how much of it is accepted.
        if self.block.len() + payload.len() > self.config.max_header_list.max(DEFAULT_MAX_FRAME) {
            return self.fail(ErrorCode::EnhanceYourCalm);
        }
        self.block.extend_from_slice(payload);
        if h.has(flag::END_HEADERS) {
            self.in_block = false;
            let block = std::mem::take(&mut self.block);
            self.headers_complete(&block, streamed);
            self.block = block;
        }
    }

    /// A whole header block has arrived for `block_stream`.
    fn headers_complete(&mut self, block: &[u8], streamed: &mut dyn FnMut(&RequestBuf) -> bool) {
        let (id, end_stream) = (self.block_stream, self.block_end_stream);
        if self.block_kind != BlockKind::New {
            if self.decoder.decode(block, |_, _| true).is_err() {
                return self.fail(ErrorCode::Compression);
            }
            if self.block_kind == BlockKind::Trailers {
                self.end_request(id);
            }
            return;
        }

        let mut req = self.pool.pop().unwrap_or_default();
        req.clear();
        req.stream = id;
        let parsed = {
            let mut parser =
                FieldParser::new(&mut req, &mut self.scratch, self.config.max_header_list);
            self.decoder
                .decode(block, |name, value| {
                    parser.field(name, value);
                    true
                })
                .map(|()| parser.finish())
        };
        let mut stream = Stream {
            id,
            req: None,
            recv_open: !end_stream,
            delivered: false,
            discard: false,
            responded: false,
            started: self.now,
            recv_window: self.initial_window,
            send_window: self.peer_initial_window,
            content_length: None,
            received: 0,
            out: None,
            moved: false,
            stalled_since: None,
            streaming: false,
            inbox: Vec::new(),
            unreleased: 0,
            queue: Queue::default(),
            finish: Finish::Open,
            closed_local: false,
        };
        match parsed {
            Err(_) => {
                self.recycle(req);
                self.fail(ErrorCode::Compression);
            }
            Ok(Parsed::Malformed) => {
                self.recycle(req);
                self.reset(id, ErrorCode::Protocol);
            }
            Ok(Parsed::Reject(status)) => {
                self.recycle(req);
                stream.discard = true;
                self.streams.push(stream);
                self.respond(id, Response::new(status), false, self.now);
            }
            Ok(Parsed::Accept {
                content_length,
                expect_continue,
            }) => {
                stream.content_length = content_length;
                if end_stream && content_length.is_some_and(|n| n != 0) {
                    self.recycle(req);
                    self.reset(id, ErrorCode::Protocol);
                } else if streamed(&req) {
                    stream.streaming = true;
                    stream.req = Some(req);
                    self.streams.push(stream);
                    if expect_continue && !end_stream {
                        self.write_head(id, StatusCode::CONTINUE, &HeaderList::new(), None, false);
                    }
                    self.arrived(id, self.streams.len() - 1);
                } else if content_length.is_some_and(|n| n > self.config.max_body as u64) {
                    // Only collected bodies have a size limit.
                    self.recycle(req);
                    stream.discard = true;
                    self.streams.push(stream);
                    self.respond(
                        id,
                        Response::new(StatusCode::PAYLOAD_TOO_LARGE),
                        false,
                        self.now,
                    );
                } else if !end_stream {
                    stream.req = Some(req);
                    self.streams.push(stream);
                    if expect_continue {
                        self.write_head(id, StatusCode::CONTINUE, &HeaderList::new(), None, false);
                    }
                } else {
                    stream.req = Some(req);
                    self.streams.push(stream);
                    self.arrived(id, self.streams.len() - 1);
                }
            }
        }
    }

    /// The peer finished sending the request on `id`.
    fn end_request(&mut self, id: u32) {
        let Some(idx) = self.find(id) else {
            return;
        };
        let Some(s) = self.streams.get_mut(idx) else {
            return;
        };
        s.recv_open = false;
        if s.discard {
            return;
        }
        if s.content_length.is_some_and(|n| n != s.received) {
            return self.stream_error(id, ErrorCode::Protocol);
        }
        if !s.streaming {
            self.arrived(id, idx);
        } else if s.delivered {
            self.events.push_back(Event::End(id));
        }
    }

    // ----- starting -----------------------------------------------------

    /// The request on `id`, at `idx`, is here: whole, or its head when it
    /// is streamed. Start it, now or when its turn comes.
    fn arrived(&mut self, id: u32, idx: usize) {
        if self.waiting.is_empty() && self.starts.take() {
            self.start(idx);
        } else {
            self.waiting.push_back(id);
        }
    }

    /// Start the requests that wait for it, as far as [`Starts`] allows.
    fn start_waiting(&mut self) {
        self.starts.pass(self.now);
        while let Some(&id) = self.waiting.front() {
            if !self.starts.take() {
                break;
            }
            self.waiting.pop_front();
            if let Some(idx) = self.find(id) {
                self.start(idx);
            }
        }
    }

    /// Hand the request at `idx` to the driver, with what has arrived of
    /// its body.
    fn start(&mut self, idx: usize) {
        let Some(s) = self.streams.get_mut(idx) else {
            return;
        };
        let Some(req) = s.req.take() else {
            return;
        };
        s.delivered = true;
        if !s.streaming {
            self.events.push_back(Event::Request(req));
            return;
        }
        self.events.push_back(Event::Open(req));
        if !s.inbox.is_empty() {
            self.events.push_back(Event::Data(s.id));
        }
        if !s.recv_open {
            self.events.push_back(Event::End(s.id));
        }
    }

    /// The response on the stream at `idx` has started.
    fn answered(&mut self, idx: usize) {
        let Some(s) = self.streams.get_mut(idx) else {
            return;
        };
        s.responded = true;
        if s.delivered {
            self.starts.answered();
            self.start_waiting();
        }
    }

    // ----- stream bookkeeping -------------------------------------------

    /// Since when the peer has left no room for any response, if it still
    /// leaves none.
    fn stalled(&self) -> Option<u64> {
        self.stalled_since.filter(|_| self.conn_send_window <= 0)
    }

    fn find(&self, id: u32) -> Option<usize> {
        self.streams.iter().position(|s| s.id == id)
    }

    /// The memory that the buffers of the stream at `idx` take.
    #[cfg(test)]
    pub(super) fn held(&self, idx: usize) -> usize {
        self.streams
            .get(idx)
            .map_or(0, |s| s.inbox.capacity() + s.queue.capacity())
    }

    /// Whether the peer has not opened `id` yet.
    fn is_idle(&self, id: u32) -> bool {
        id > self.highest
    }

    /// Whether late frames for closed stream `id` are expected: it was
    /// reset here recently, or opened after GOAWAY.
    fn is_ignored(&self, id: u32) -> bool {
        self.closing || self.reset_ring.contains(&id)
    }

    /// Queue a control frame, counting it against the backlog limit.
    fn control(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        let before = self.out.len();
        write(&mut self.out);
        self.control_backlog += self.out.len() - before;
    }

    /// Send RST_STREAM for a stream that is not (or no longer) tracked.
    fn reset(&mut self, id: u32, code: ErrorCode) {
        self.control(|out| frame::write_rst_stream(out, id, code));
        if self.reset_ring.capacity() == 0 {
            self.reset_ring.reserve_exact(self.remembered);
        }
        if self.reset_ring.len() < self.remembered {
            self.reset_ring.push(id);
        } else if let Some(slot) = self.reset_ring.get_mut(self.reset_cursor) {
            *slot = id;
            self.reset_cursor = (self.reset_cursor + 1) % self.remembered;
        }
    }

    /// A stream error (RFC 9113 section 5.4.2): reset the stream and
    /// forget it.
    fn stream_error(&mut self, id: u32, code: ErrorCode) {
        self.reset(id, code);
        if let Some(idx) = self.find(id) {
            self.remove(idx, true);
        }
    }

    /// Forget the stream at `idx`. With `notify`, tell the driver if its
    /// request is out being handled.
    fn remove(&mut self, idx: usize, notify: bool) {
        if idx >= self.streams.len() {
            return;
        }
        let stream = self.streams.swap_remove(idx);
        if !self.waiting.is_empty() {
            self.waiting.retain(|&id| id != stream.id);
        }
        if let Some(req) = stream.req {
            self.recycle(req);
        }
        if let Some(sent) = stream.out {
            sent.body.recycle();
        }
        pool::give(stream.queue.into_buffer());
        pool::give(stream.inbox);
        if notify && stream.delivered && !stream.closed_local {
            self.events.push_back(Event::Reset(stream.id));
        }
        if self.streams.is_empty() {
            self.idle_since = self.now;
        }
    }

    /// Refuse the request arriving on `id` with `status`, ignoring the
    /// rest of it.
    fn reject(&mut self, id: u32, status: StatusCode) {
        let Some(s) = self.find(id).and_then(|i| self.streams.get_mut(i)) else {
            return;
        };
        s.discard = true;
        if let Some(req) = s.req.take() {
            self.recycle(req);
        }
        self.respond(id, Response::new(status), false, self.now);
    }

    /// The response on the stream at `idx` has been sent in full.
    fn finish_send(&mut self, idx: usize) {
        let Some(s) = self.streams.get(idx) else {
            return;
        };
        if s.recv_open {
            // Answered before the request finished: tell the peer to stop
            // sending it (RFC 9113 section 8.1).
            let id = s.id;
            self.reset(id, ErrorCode::NoError);
        }
        self.remove(idx, false);
    }

    /// A connection error (RFC 9113 section 5.4.1): send GOAWAY and stop.
    fn fail(&mut self, code: ErrorCode) {
        if !self.dead {
            self.dead = true;
            frame::write_goaway(&mut self.out, self.highest, code);
        }
    }

    // ----- sending ------------------------------------------------------

    /// Queue the head of a response.
    fn write_head(
        &mut self,
        id: u32,
        status: StatusCode,
        headers: &HeaderList,
        content_length: Option<usize>,
        end_stream: bool,
    ) {
        self.write_block(id, Some(status), headers, content_length, end_stream);
    }

    /// Queue a HEADERS frame (and CONTINUATION frames if needed): a
    /// response head when `status` is given, trailers otherwise.
    fn write_block(
        &mut self,
        id: u32,
        status: Option<StatusCode>,
        headers: &HeaderList,
        content_length: Option<usize>,
        end_stream: bool,
    ) {
        let mut block = std::mem::take(&mut self.hbuf);
        block.clear();
        self.encoder.begin(&mut block);
        if let Some(status) = status {
            let code = status.as_u16();
            let digits = [
                b'0' + (code / 100 % 10) as u8,
                b'0' + (code / 10 % 10) as u8,
                b'0' + (code % 10) as u8,
            ];
            self.encoder
                .field(&mut block, b":status", &digits, false, true);
            if code >= 200 {
                self.encoder
                    .field(&mut block, b"date", &self.date, false, true);
            }
        }
        if let Some(n) = content_length {
            let mut digits = [0u8; 20];
            // Lengths vary too much to be worth a table entry.
            self.encoder.field(
                &mut block,
                b"content-length",
                format_usize(n, &mut digits),
                false,
                false,
            );
        }
        let mut name_buf = std::mem::take(&mut self.scratch);
        for (name, value) in headers.iter() {
            name_buf.clear();
            name_buf.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
            // Set by the connection, or connection-specific and so not
            // allowed in HTTP/2 (RFC 9113 section 8.2.2).
            if RESERVED.contains(&name_buf.as_slice()) {
                continue;
            }
            let sensitive = SENSITIVE.contains(&name_buf.as_slice());
            self.encoder
                .field(&mut block, &name_buf, value.as_bytes(), sensitive, true);
        }
        self.scratch = name_buf;

        let max = self.peer_max_frame;
        let mut chunks = block.chunks(max);
        let first = chunks.next().unwrap_or(&[]);
        let single = block.len() <= max;
        let mut flags = if end_stream { flag::END_STREAM } else { 0 };
        if single {
            flags |= flag::END_HEADERS;
        }
        frame::write_header(&mut self.out, first.len(), kind::HEADERS, flags, id);
        self.out.extend_from_slice(first);
        let mut rest = chunks.peekable();
        while let Some(chunk) = rest.next() {
            let flags = if rest.peek().is_none() {
                flag::END_HEADERS
            } else {
                0
            };
            frame::write_header(&mut self.out, chunk.len(), kind::CONTINUATION, flags, id);
            self.out.extend_from_slice(chunk);
        }
        self.hbuf = block;
    }
}

/// Response headers the connection writes itself or must not forward.
const RESERVED: [&[u8]; 7] = [
    b"content-length",
    b"date",
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Response headers marked never-indexed.
const SENSITIVE: [&[u8]; 3] = [b"set-cookie", b"authorization", b"proxy-authorization"];

fn format_usize(mut n: usize, digits: &mut [u8; 20]) -> &[u8] {
    let mut used = 0;
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + (n % 10) as u8;
        used += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    digits.get(20 - used..).unwrap_or(b"0")
}
