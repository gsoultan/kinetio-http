//! The server side of one HTTP/2 connection as a sans-I/O state machine
//! (RFC 9113).
//!
//! Bytes from the peer go in through [`Connection::receive`]; complete
//! requests come out of [`Connection::poll_event`]; responses go in through
//! [`Connection::respond`]; bytes for the peer come out of
//! [`Connection::transmit`]. Time is a millisecond counter the caller
//! supplies, so nothing here reads a clock or touches a socket.

use std::collections::VecDeque;

use tachyon_core::{
    is_token_byte, is_value_byte, Body, HeaderIndex, HeaderList, Headers, Method, Response,
    StatusCode,
};

use super::frame::{
    self, flag, kind, setting, ErrorCode, FrameHeader, DEFAULT_MAX_FRAME, DEFAULT_WINDOW,
    HEADER_LEN, MAX_WINDOW, PREFACE,
};
use super::hpack::{Decoder, Encoder, HpackError, ENTRY_OVERHEAD};
use crate::date::DATE_LEN;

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

/// Streams the peer may reset before any response starts, on top of twice
/// the number of responses completed, before the connection is closed
/// (the "rapid reset" attack, CVE-2023-44487).
const RESET_ALLOWANCE: u64 = 100;

/// How many recently reset stream ids are remembered, so frames the peer
/// sent before it saw the reset are ignored instead of treated as errors.
const RESET_RING: usize = 32;

/// The dynamic table size advertised by default (and never changed here).
const HEADER_TABLE_SIZE: usize = 4096;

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

/// A complete request, owned so it can outlive the frames it arrived in.
/// Give it back with [`Connection::recycle`] to reuse its buffers.
#[derive(Debug, Default)]
pub struct RequestBuf {
    stream: u32,
    method: Option<Method>,
    target: (u32, u32),
    head: Vec<u8>,
    index: Vec<HeaderIndex>,
    body: Vec<u8>,
}

impl RequestBuf {
    /// The stream the request arrived on; pass it to [`Connection::respond`].
    #[must_use]
    pub fn stream(&self) -> u32 {
        self.stream
    }

    /// The request method.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method.unwrap_or(Method::Get)
    }

    /// The `:path` pseudo-header: path and optional query.
    #[must_use]
    pub fn target(&self) -> &str {
        self.head
            .get(self.target.0 as usize..self.target.1 as usize)
            .and_then(|t| std::str::from_utf8(t).ok())
            .unwrap_or("/")
    }

    /// The headers. `:authority` appears as `host`, and split `cookie`
    /// fields are joined into one.
    #[must_use]
    pub fn headers(&self) -> Headers<'_> {
        Headers::new(&self.head, &self.index)
    }

    /// The whole request body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    fn clear(&mut self) {
        self.stream = 0;
        self.method = None;
        self.target = (0, 0);
        self.head.clear();
        self.index.clear();
        self.body.clear();
    }

    fn push_header(&mut self, name: &[u8], value: &[u8]) {
        let name_start = self.head.len() as u32;
        self.head.extend_from_slice(name);
        let value_start = self.head.len() as u32;
        self.head.extend_from_slice(value);
        self.index.push(HeaderIndex::new(
            (name_start, value_start),
            (value_start, self.head.len() as u32),
        ));
    }
}

/// Something the connection needs its driver to act on.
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
    sbuf: Vec<u8>,
    ssent: usize,
    finish: Finish,
    /// The application has said everything it will on this stream.
    closed_local: bool,
    /// The request while it is still arriving.
    req: Option<RequestBuf>,
    /// The peer has not finished sending the request.
    recv_open: bool,
    /// The request was handed out as an [`Event::Request`].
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

/// How a request's header block turned out.
enum Parsed {
    Accept {
        content_length: Option<u64>,
        expect_continue: bool,
    },
    /// Malformed (RFC 9113 section 8.1.1): reset the stream.
    Malformed,
    /// Well-formed but refused with this status.
    Reject(StatusCode),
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
    /// Whether our first header block (which carries a table size update
    /// to zero, since the encoder never indexes) has been written.
    table_update_sent: bool,

    streams: Vec<Stream>,
    /// Highest stream id the peer has opened.
    highest: u32,
    reset_ring: [u32; RESET_RING],
    reset_cursor: usize,
    peer_resets: u64,
    completed: u64,
    idle_since: u64,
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
            table_update_sent: false,
            streams: Vec::new(),
            highest: 0,
            reset_ring: [0; RESET_RING],
            reset_cursor: 0,
            peer_resets: 0,
            completed: 0,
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

    /// Return a request's buffers for reuse.
    pub fn recycle(&mut self, mut req: RequestBuf) {
        if self.pool.len() < 32 && req.body.capacity() <= 256 * 1024 {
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
        if let Some(s) = self.streams.get_mut(idx) {
            s.responded = true;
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
        loop {
            let mut progressed = false;
            let mut i = 0;
            while let Some(s) = self.streams.get_mut(i) {
                if out.len() >= SEND_TARGET || self.conn_send_window <= 0 {
                    break;
                }
                let (rest, ends) = if let Some(o) = &s.out {
                    (o.body.as_bytes().get(o.sent..).unwrap_or(&[]), true)
                } else {
                    (
                        s.sbuf.get(s.ssent..).unwrap_or(&[]),
                        matches!(s.finish, Finish::End),
                    )
                };
                let allowed = s.send_window.min(self.conn_send_window).max(0) as usize;
                let n = rest.len().min(self.peer_max_frame).min(allowed);
                if n == 0 {
                    i += 1;
                    continue;
                }
                let drained = n == rest.len();
                let last = drained && ends;
                let flags = if last { flag::END_STREAM } else { 0 };
                frame::write_header(out, n, kind::DATA, flags, s.id);
                out.extend_from_slice(rest.get(..n).unwrap_or(&[]));
                if let Some(o) = &mut s.out {
                    o.sent += n;
                } else if drained {
                    s.sbuf.clear();
                    s.ssent = 0;
                } else {
                    s.ssent += n;
                }
                s.send_window -= n as i64;
                self.conn_send_window -= n as i64;
                progressed = true;
                if last {
                    // Removes the stream at `i`; the one swapped into its
                    // place is visited next.
                    self.finish_send(i);
                } else if drained && matches!(s.finish, Finish::Trailers(_)) {
                    let id = s.id;
                    if let Finish::Trailers(trailers) =
                        std::mem::replace(&mut s.finish, Finish::Open)
                    {
                        self.write_block(id, None, &trailers, None, true);
                    }
                    self.finish_send(i);
                } else {
                    i += 1;
                }
            }
            if !progressed {
                break;
            }
            sent_data = true;
        }
        // Resets written by `finish_send` while sending.
        out.append(&mut self.out);

        let waiting = self
            .streams
            .iter()
            .any(|s| s.out.is_some() || s.ssent < s.sbuf.len());
        if waiting && !sent_data {
            self.stalled_since.get_or_insert(now);
        } else {
            self.stalled_since = None;
        }
    }

    /// Take the body bytes that have arrived on a streamed request,
    /// appending them to `into`.
    pub fn read(&mut self, stream: u32, into: &mut Vec<u8>) {
        if let Some(s) = self.find(stream).and_then(|i| self.streams.get_mut(i)) {
            into.append(&mut s.inbox);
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
        if let Some(s) = self.streams.get_mut(idx) {
            s.responded = true;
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
        if s.sbuf.is_empty() {
            std::mem::swap(&mut s.sbuf, data);
        } else {
            s.sbuf.append(data);
        }
        true
    }

    /// Bytes of a streamed response queued and not yet framed, or `None`
    /// if the stream is gone. Drivers hold data back while this is large.
    #[must_use]
    pub fn buffered(&self, stream: u32) -> Option<usize> {
        self.find(stream)
            .and_then(|i| self.streams.get(i))
            .map(|s| s.sbuf.len() - s.ssent.min(s.sbuf.len()))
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
        if s.ssent < s.sbuf.len() {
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
        if let Some(since) = self.stalled_since {
            consider(since.saturating_add(request));
        }
        for s in &self.streams {
            if s.recv_open && !s.discard && !s.streaming {
                consider(s.started.saturating_add(request));
            }
        }
        deadline
    }

    /// Act on every deadline that has passed at `now`: close an idle or
    /// stalled connection, answer `408` to requests that took too long.
    pub fn handle_timeout(&mut self, now: u64) {
        self.now = now;
        if self.dead {
            return;
        }
        let request = self.config.request_timeout_ms;
        let idle = self.streams.is_empty()
            && !self.in_block
            && now >= self.idle_since.saturating_add(self.config.idle_timeout_ms);
        let stalled = self
            .stalled_since
            .is_some_and(|since| now >= since.saturating_add(request));
        if idle || stalled {
            self.fail(ErrorCode::NoError);
            return;
        }
        if self.in_block && now >= self.block_started.saturating_add(request) {
            self.fail(ErrorCode::EnhanceYourCalm);
            return;
        }
        let mut i = 0;
        while let Some(s) = self.streams.get(i) {
            let (id, late) = (
                s.id,
                s.recv_open
                    && !s.discard
                    && !s.streaming
                    && now >= s.started.saturating_add(request),
            );
            if late {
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
                // The table size does not matter to an encoder that never
                // indexes; unknown settings are ignored.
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
        let Some(idx) = self.find(h.stream) else {
            return;
        };
        if self.streams.get(idx).is_some_and(|s| !s.responded) {
            self.peer_resets += 1;
            if self.peer_resets > RESET_ALLOWANCE + 2 * self.completed {
                return self.fail(ErrorCode::EnhanceYourCalm);
            }
        }
        self.remove(idx, true);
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
                if let Some(req) = &mut s.req {
                    req.body.extend_from_slice(data);
                } else if s.streaming && !data.is_empty() {
                    s.inbox.extend_from_slice(data);
                    self.events.push_back(Event::Data(id));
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
        let parsed = parse_request(
            &mut self.decoder,
            block,
            &mut req,
            &mut self.scratch,
            &self.config,
        );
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
            streaming: false,
            inbox: Vec::new(),
            unreleased: 0,
            sbuf: Vec::new(),
            ssent: 0,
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
                    stream.delivered = true;
                    self.streams.push(stream);
                    if expect_continue && !end_stream {
                        self.write_head(id, StatusCode::CONTINUE, &HeaderList::new(), None, false);
                    }
                    self.events.push_back(Event::Open(req));
                    if end_stream {
                        self.events.push_back(Event::End(id));
                    }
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
                    stream.delivered = true;
                    self.streams.push(stream);
                    self.events.push_back(Event::Request(req));
                }
            }
        }
    }

    /// The peer finished sending the request on `id`.
    fn end_request(&mut self, id: u32) {
        let Some(s) = self.find(id).and_then(|i| self.streams.get_mut(i)) else {
            return;
        };
        s.recv_open = false;
        if s.discard {
            return;
        }
        if s.content_length.is_some_and(|n| n != s.received) {
            return self.stream_error(id, ErrorCode::Protocol);
        }
        if s.streaming {
            self.events.push_back(Event::End(id));
        } else if let Some(req) = s.req.take() {
            s.delivered = true;
            self.events.push_back(Event::Request(req));
        }
    }

    // ----- stream bookkeeping -------------------------------------------

    fn find(&self, id: u32) -> Option<usize> {
        self.streams.iter().position(|s| s.id == id)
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
        if let Some(slot) = self.reset_ring.get_mut(self.reset_cursor) {
            *slot = id;
        }
        self.reset_cursor = (self.reset_cursor + 1) % RESET_RING;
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
        if let Some(req) = stream.req {
            self.recycle(req);
        }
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
        self.completed += 1;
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
        if !self.table_update_sent {
            // Dynamic table size update to zero: this encoder never
            // indexes, so no later setting of the peer's can be violated.
            block.push(0x20);
            self.table_update_sent = true;
        }
        if let Some(status) = status {
            let code = status.as_u16();
            let digits = [
                b'0' + (code / 100 % 10) as u8,
                b'0' + (code / 10 % 10) as u8,
                b'0' + (code % 10) as u8,
            ];
            Encoder::field(&mut block, b":status", &digits, false);
            if code >= 200 {
                Encoder::field(&mut block, b"date", &self.date, false);
            }
        }
        if let Some(n) = content_length {
            let mut digits = [0u8; 20];
            Encoder::field(
                &mut block,
                b"content-length",
                format_usize(n, &mut digits),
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
            Encoder::field(&mut block, &name_buf, value.as_bytes(), sensitive);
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

fn parse_u64(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// Decode a request's header block into `req`, validating it as RFC 9113
/// section 8 requires. The block is always decoded to its end, so the
/// HPACK table stays in sync even when the request is refused.
fn parse_request(
    decoder: &mut Decoder,
    block: &[u8],
    req: &mut RequestBuf,
    cookie: &mut Vec<u8>,
    config: &Config,
) -> Result<Parsed, HpackError> {
    let mut malformed = false;
    let mut too_large = false;
    let mut size = 0usize;
    let mut seen_regular = false;
    let mut method_seen = false;
    let mut scheme_seen = false;
    let mut path_seen = false;
    let mut authority_seen = false;
    let mut content_length: Option<u64> = None;
    let mut expect_continue = false;
    cookie.clear();

    decoder.decode(block, |name, value| {
        size = size.saturating_add(name.len() + value.len() + ENTRY_OVERHEAD);
        if size > config.max_header_list {
            too_large = true;
        }
        if too_large || malformed {
            return true;
        }
        if !value.iter().all(|&b| is_value_byte(b))
            || matches!(value.first(), Some(b' ' | b'\t'))
            || matches!(value.last(), Some(b' ' | b'\t'))
        {
            malformed = true;
            return true;
        }
        if name.first() == Some(&b':') {
            let seen = match name {
                b":method" => &mut method_seen,
                b":scheme" => &mut scheme_seen,
                b":path" => &mut path_seen,
                b":authority" => &mut authority_seen,
                _ => {
                    malformed = true;
                    return true;
                }
            };
            if *seen || seen_regular {
                malformed = true;
                return true;
            }
            *seen = true;
            match name {
                b":method" => req.method = Method::from_bytes(value),
                b":path" => {
                    let valid = (value.first() == Some(&b'/') || value == b"*")
                        && value.iter().all(|b| (0x21..=0x7e).contains(b));
                    if !valid {
                        malformed = true;
                        return true;
                    }
                    let start = req.head.len() as u32;
                    req.head.extend_from_slice(value);
                    req.target = (start, req.head.len() as u32);
                }
                b":authority" => req.push_header(b"host", value),
                _ => malformed |= value.is_empty(),
            }
            return true;
        }
        seen_regular = true;
        let valid_name = !name.is_empty()
            && name
                .iter()
                .all(|&b| is_token_byte(b) && !b.is_ascii_uppercase());
        if !valid_name {
            malformed = true;
            return true;
        }
        match name {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => malformed = true,
            b"te" if value != b"trailers" => malformed = true,
            // `:authority` already became the host header.
            b"host" if authority_seen => {}
            b"cookie" => {
                if !cookie.is_empty() {
                    cookie.extend_from_slice(b"; ");
                }
                cookie.extend_from_slice(value);
            }
            b"content-length" => match (parse_u64(value), content_length) {
                (Some(n), None) => {
                    content_length = Some(n);
                    req.push_header(name, value);
                }
                (Some(n), Some(previous)) if n == previous => {}
                _ => malformed = true,
            },
            _ => {
                expect_continue |= name == b"expect" && value.eq_ignore_ascii_case(b"100-continue");
                req.push_header(name, value);
            }
        }
        true
    })?;

    if !cookie.is_empty() && !too_large {
        req.push_header(b"cookie", cookie);
    }
    if too_large {
        return Ok(Parsed::Reject(StatusCode::HEADER_FIELDS_TOO_LARGE));
    }
    if malformed || !method_seen {
        return Ok(Parsed::Malformed);
    }
    // Unknown methods, and CONNECT (which has its own pseudo-header rules
    // and would need tunnelling), are refused.
    if matches!(req.method, None | Some(Method::Connect)) {
        return Ok(Parsed::Reject(StatusCode::NOT_IMPLEMENTED));
    }
    if !scheme_seen || !path_seen {
        return Ok(Parsed::Malformed);
    }
    Ok(Parsed::Accept {
        content_length,
        expect_continue,
    })
}
