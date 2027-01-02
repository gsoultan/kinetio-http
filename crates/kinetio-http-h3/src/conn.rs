//! The server side of one HTTP/3 connection (RFC 9114), free of I/O.
//!
//! It owns the QUIC connection underneath. Datagrams go in through
//! [`Connection::receive`] and come out of [`Connection::transmit`];
//! requests come out of [`Connection::poll_event`] and responses go in
//! through [`Connection::respond`], or piece by piece for a streamed
//! exchange. Times are microseconds, as for QUIC.

use std::collections::{BTreeMap, VecDeque};

use kinetio_http_codec::date::DATE_LEN;
use kinetio_http_codec::request::{FieldParser, Parsed, RequestBuf};
use kinetio_http_core::{Body, HeaderList, Queue, Response, StatusCode};
use kinetio_http_quic::conn::{Closed, Connection as Quic, Event as QuicEvent, StreamError};
use kinetio_http_quic::varint;

use crate::qpack;

/// HTTP/3 error codes (RFC 9114, section 8.1; RFC 9204, section 6).
pub mod error {
    #![allow(missing_docs)]
    pub const NO_ERROR: u64 = 0x100;
    pub const GENERAL_PROTOCOL_ERROR: u64 = 0x101;
    pub const INTERNAL_ERROR: u64 = 0x102;
    pub const STREAM_CREATION_ERROR: u64 = 0x103;
    pub const CLOSED_CRITICAL_STREAM: u64 = 0x104;
    pub const FRAME_UNEXPECTED: u64 = 0x105;
    pub const FRAME_ERROR: u64 = 0x106;
    pub const EXCESSIVE_LOAD: u64 = 0x107;
    pub const SETTINGS_ERROR: u64 = 0x109;
    pub const MISSING_SETTINGS: u64 = 0x10a;
    pub const REQUEST_REJECTED: u64 = 0x10b;
    pub const REQUEST_CANCELLED: u64 = 0x10c;
    pub const REQUEST_INCOMPLETE: u64 = 0x10d;
    pub const MESSAGE_ERROR: u64 = 0x10e;
    pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x200;
}

mod frame {
    pub(super) const DATA: u64 = 0x00;
    pub(super) const HEADERS: u64 = 0x01;
    pub(super) const CANCEL_PUSH: u64 = 0x03;
    pub(super) const SETTINGS: u64 = 0x04;
    pub(super) const PUSH_PROMISE: u64 = 0x05;
    pub(super) const GOAWAY: u64 = 0x07;
    pub(super) const MAX_PUSH_ID: u64 = 0x0d;
}

/// `SETTINGS_MAX_FIELD_SECTION_SIZE`.
const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
/// The largest frame accepted on the control stream.
const MAX_CONTROL_FRAME: u64 = 16 * 1024;
/// A streamed request body is left in QUIC's buffers, where flow control
/// holds the client back, while this much of it waits to be read.
const INBOX_HIGH_WATER: usize = 64 * 1024;

/// Response headers the connection writes itself or must not forward
/// (RFC 9114, section 4.2).
const RESERVED: [&[u8]; 7] = [
    b"content-length",
    b"date",
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"upgrade",
];

/// Response headers marked never to be indexed.
const SENSITIVE: [&[u8]; 3] = [b"set-cookie", b"authorization", b"proxy-authorization"];

/// Limits on what a client may send.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The largest request head accepted, counted as RFC 9114 section
    /// 4.2.2 does.
    pub max_header_list: usize,
    /// The largest request body collected in memory. Streamed bodies are
    /// not limited.
    pub max_body: usize,
    /// How long a request may take to arrive, in microseconds, from its
    /// first byte: its head if it is streamed, all of it otherwise. A
    /// response of which the client takes nothing for this long is
    /// abandoned too.
    pub request_timeout: u64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            max_header_list: 16 * 1024,
            max_body: 2 * 1024 * 1024,
            request_timeout: 30_000_000,
        }
    }
}

/// Something the connection needs its driver to act on. The number is
/// the request's stream.
#[derive(Debug)]
pub enum Event {
    /// A complete request. Answer it with [`Connection::respond`].
    Request(u64, RequestBuf),
    /// The head of a request the driver chose to handle as a stream. Its
    /// body arrives through [`Event::Data`] and [`Event::End`]; answer it
    /// with [`Connection::send_head`], [`Connection::send_data`] and
    /// [`Connection::finish`].
    Open(u64, RequestBuf),
    /// More body bytes are waiting in [`Connection::read`].
    Data(u64),
    /// The client finished sending the body.
    End(u64),
    /// The request was abandoned by the client, or the connection ended:
    /// its response is no longer wanted.
    Reset(u64),
}

/// Where a request stream is in what it receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recv {
    /// Waiting for the HEADERS frame.
    Head,
    /// DATA frames, or trailers, may follow.
    Body,
    /// Trailers were received: nothing but unknown frames may follow.
    Trailers,
    /// Nothing more is wanted: what arrives is thrown away.
    Discard,
}

struct Request {
    /// Bytes from QUIC not yet parsed.
    input: Vec<u8>,
    /// Bytes of the current DATA frame still to arrive.
    data_left: u64,
    /// Bytes of an unknown frame still to be skipped.
    skip_left: u64,
    recv: Recv,
    /// The client's side of the stream has ended and been handled.
    ended: bool,
    /// The request while its body is being collected.
    collecting: Option<RequestBuf>,
    streaming: bool,
    /// Whether the driver has been given the request.
    delivered: bool,
    /// A streamed body waiting for [`Connection::read`].
    inbox: Vec<u8>,
    data_notified: bool,
    content_length: Option<u64>,
    received: u64,
    /// Frames that QUIC has not taken yet.
    out: Queue,
    /// The body of a response given whole, after `out`.
    body: Body,
    body_sent: usize,
    /// End the stream once everything is written.
    finish: bool,
    finished: bool,
    /// When its first byte arrived.
    started: u64,
    /// Since when QUIC has taken none of what waits to be sent.
    stalled: Option<u64>,
    /// How much the client had not acknowledged then.
    unread: usize,
}

impl Request {
    fn new(started: u64) -> Request {
        Request {
            input: Vec::new(),
            data_left: 0,
            skip_left: 0,
            recv: Recv::Head,
            ended: false,
            collecting: None,
            streaming: false,
            delivered: false,
            inbox: Vec::new(),
            data_notified: false,
            content_length: None,
            received: 0,
            out: Queue::default(),
            body: Body::Empty,
            body_sent: 0,
            finish: false,
            finished: false,
            started,
            stalled: None,
            unread: 0,
        }
    }

    /// Since when the client keeps the server waiting, if it does.
    fn waiting_since(&self) -> Option<u64> {
        let arriving = !self.ended && !self.streaming && self.recv != Recv::Discard;
        let arriving = arriving.then_some(self.started);
        match (arriving, self.stalled) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// What a unidirectional stream from the client is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UniKind {
    Control,
    /// QPACK's encoder or decoder stream. With no dynamic table there is
    /// nothing to learn from either.
    Qpack,
}

struct Uni {
    kind: Option<UniKind>,
    input: Vec<u8>,
}

/// The server side of an HTTP/3 connection.
pub struct Connection {
    quic: Quic,
    config: Config,
    now: u64,
    requests: BTreeMap<u64, Request>,
    /// No request is late before this. It may be too early, which costs a
    /// look at them all, once in a while.
    late_at: Option<u64>,
    unis: BTreeMap<u64, Uni>,
    /// The highest request stream seen.
    highest_request: Option<u64>,
    /// Our control stream, once the handshake is done.
    control: Option<u64>,
    peer_control_seen: bool,
    peer_settings_seen: bool,
    /// Requests on streams from this one up are refused: GOAWAY was sent.
    refuse_from: Option<u64>,
    events: VecDeque<Event>,
    pool: Vec<RequestBuf>,
    date: [u8; DATE_LEN],
    scratch: Vec<u8>,
    block: Vec<u8>,
    cookie: Vec<u8>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("quic", &self.quic)
            .field("requests", &self.requests.len())
            .finish_non_exhaustive()
    }
}

fn write_frame_header(out: &mut Vec<u8>, kind: u64, len: usize) {
    varint::write(out, kind);
    varint::write(out, len as u64);
}

/// The frame type and length at the front of `input`, and how many bytes
/// they take, once both are complete.
fn frame_header(input: &[u8]) -> Option<(u64, u64, usize)> {
    let (kind, rest) = varint::read(input)?;
    let (len, rest) = varint::read(rest)?;
    Some((kind, len, input.len() - rest.len()))
}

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

/// Decides, from the connection and a request's head, whether it is handled as a stream.
pub type Streamed<'a> = dyn FnMut(&Quic, &RequestBuf) -> bool + 'a;

impl Connection {
    /// An HTTP/3 connection over `quic`, whose handshake may still be in
    /// progress.
    #[must_use]
    pub fn new(quic: Quic, config: Config) -> Connection {
        Connection {
            quic,
            config,
            now: 0,
            requests: BTreeMap::new(),
            late_at: None,
            unis: BTreeMap::new(),
            highest_request: None,
            control: None,
            peer_control_seen: false,
            peer_settings_seen: false,
            refuse_from: None,
            events: VecDeque::new(),
            pool: Vec::new(),
            date: *b"Thu, 01 Jan 1970 00:00:00 GMT",
            scratch: Vec::new(),
            block: Vec::new(),
            cookie: Vec::new(),
        }
    }

    /// The QUIC connection underneath.
    #[must_use]
    pub fn quic(&self) -> &Quic {
        &self.quic
    }

    /// Set the value of the `date` header on responses.
    pub fn set_date(&mut self, date: &[u8; DATE_LEN]) {
        self.date = *date;
    }

    /// Say what time it is, before answering requests that the driver took
    /// a while over: how long a client takes nothing is counted from then.
    pub fn set_now(&mut self, now: u64) {
        self.now = self.now.max(now);
    }

    /// The next thing the driver should act on.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Give a request's buffers back for reuse.
    pub fn recycle(&mut self, mut req: RequestBuf) {
        if self.pool.len() < 32 && req.is_reusable() {
            req.clear();
            self.pool.push(req);
        }
    }

    /// Requests in progress.
    #[must_use]
    pub fn active(&self) -> usize {
        self.requests.len()
    }

    /// Whether the connection is over and can be dropped.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.quic.is_closed()
    }

    /// When [`on_timeout`](Self::on_timeout) must be called, if ever.
    #[must_use]
    pub fn deadline(&self) -> Option<u64> {
        match (self.quic.deadline(), self.late_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Process a datagram from the client. `streamed` decides, from a
    /// request's head, whether it is handled as a stream.
    pub fn receive(
        &mut self,
        now: u64,
        datagram: &mut [u8],
        streamed: &mut dyn FnMut(&RequestBuf) -> bool,
    ) {
        self.receive_with(now, datagram, &mut |_, req| streamed(req));
    }

    /// As [`receive`](Self::receive), for a `streamed` that also wants to
    /// know what the connection's handshake settled, which is complete
    /// before the first request.
    pub fn receive_with(&mut self, now: u64, datagram: &mut [u8], streamed: &mut Streamed<'_>) {
        self.now = now;
        self.quic.receive(now, datagram);
        self.process(streamed);
    }

    /// Act on the timers that have expired by `now`.
    pub fn on_timeout(&mut self, now: u64) {
        self.now = now;
        self.quic.on_timeout(now);
        self.process(&mut |_, _| false);
        if self.late_at.is_some_and(|at| at <= now) {
            self.give_up_late(now);
        }
    }

    /// Notes that a client keeps the server waiting from now on.
    fn expect(&mut self) {
        let late = self.now.saturating_add(self.config.request_timeout);
        self.late_at = Some(self.late_at.map_or(late, |at| at.min(late)));
    }

    /// Answer `408` to requests that did not arrive in time, and abandon
    /// responses that nobody reads.
    fn give_up_late(&mut self, now: u64) {
        let timeout = self.config.request_timeout;
        let is_late = |since: u64| since.saturating_add(timeout) <= now;
        for (id, request) in &mut self.requests {
            // QUIC asks for more only once there is a lot of room. A client
            // on a slow line has read something meanwhile.
            let unread = self.quic.stream_unacknowledged(*id);
            if request.stalled.is_some_and(is_late) && unread < request.unread {
                (request.stalled, request.unread) = (Some(now), unread);
            }
        }
        let late: Vec<(u64, bool)> = self
            .requests
            .iter()
            .filter(|(_, r)| r.waiting_since().is_some_and(is_late))
            .map(|(id, r)| (*id, r.stalled.is_some_and(is_late)))
            .collect();
        for (id, is_unread) in late {
            if is_unread {
                self.reset_request(id, error::REQUEST_CANCELLED);
            } else {
                self.refuse(id, StatusCode::REQUEST_TIMEOUT);
            }
        }
        let waiting = self.requests.values().filter_map(Request::waiting_since);
        self.late_at = waiting.min().map(|since| since.saturating_add(timeout));
    }

    /// Append the next datagram to send to `out`; `false` if there is
    /// none.
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> bool {
        self.now = now;
        self.quic.transmit(now, out)
    }

    /// Stop taking new requests: the client is told to open no more, and
    /// the connection closes when those in progress are done.
    pub fn go_away(&mut self) {
        if self.refuse_from.is_some() {
            return;
        }
        let from = self.highest_request.map_or(0, |id| id + 4);
        self.refuse_from = Some(from);
        if let Some(control) = self.control {
            let mut frame = Vec::with_capacity(10);
            write_frame_header(&mut frame, frame::GOAWAY, varint::len(from));
            varint::write(&mut frame, from);
            let _ = self.quic.stream_write(control, &frame);
        }
        self.close_if_drained();
    }

    fn close_if_drained(&mut self) {
        if self.refuse_from.is_some() && self.requests.is_empty() {
            self.quic.close(self.now, error::NO_ERROR, b"");
        }
    }

    fn fail(&mut self, code: u64) {
        self.quic.close(self.now, code, b"");
    }

    // ----- Events from QUIC -----

    fn process(&mut self, streamed: &mut Streamed<'_>) {
        while let Some(event) = self.quic.poll_event() {
            match event {
                QuicEvent::Established => self.open_control(),
                QuicEvent::Readable(id) if id & 3 == 0 => self.pump_request(id, streamed),
                QuicEvent::Readable(id) => self.pump_uni(id),
                QuicEvent::Writable(id) => self.flush(id),
                QuicEvent::Stopped { id, .. } => {
                    // The client does not want the response.
                    let _ = self.quic.stream_stop(id, error::REQUEST_CANCELLED);
                    self.abandon(id);
                }
                QuicEvent::Closed(reason) => {
                    let _: Closed = reason;
                    let ids: Vec<u64> = self.requests.keys().copied().collect();
                    for id in ids {
                        self.abandon(id);
                    }
                    self.unis.clear();
                }
            }
        }
    }

    /// Forget a request, telling the driver if it has it.
    fn abandon(&mut self, id: u64) {
        if let Some(request) = self.requests.remove(&id) {
            if request.delivered {
                self.events.push_back(Event::Reset(id));
            }
            if let Some(req) = request.collecting {
                self.recycle(req);
            }
        }
        self.close_if_drained();
    }

    /// Reset a request stream in both directions.
    fn reset_request(&mut self, id: u64, code: u64) {
        let _ = self.quic.stream_reset(id, code);
        let _ = self.quic.stream_stop(id, code);
        self.abandon(id);
    }

    fn open_control(&mut self) {
        let Some(id) = self.quic.open_uni() else {
            return self.fail(error::STREAM_CREATION_ERROR);
        };
        self.control = Some(id);
        let limit = self.config.max_header_list as u64;
        let mut bytes = Vec::with_capacity(16);
        varint::write(&mut bytes, 0x00); // The stream type: control.
        let len = varint::len(SETTING_MAX_FIELD_SECTION_SIZE) + varint::len(limit);
        write_frame_header(&mut bytes, frame::SETTINGS, len);
        varint::write(&mut bytes, SETTING_MAX_FIELD_SECTION_SIZE);
        varint::write(&mut bytes, limit);
        let _ = self.quic.stream_write(id, &bytes);
    }

    // ----- The client's unidirectional streams -----

    fn pump_uni(&mut self, id: u64) {
        let uni = self.unis.entry(id).or_insert_with(|| Uni {
            kind: None,
            input: Vec::new(),
        });
        let fin = match self.quic.stream_read(id, &mut uni.input) {
            Ok((_, fin)) => fin,
            Err(StreamError::Reset(_)) => true,
            Err(_) => {
                self.unis.remove(&id);
                return;
            }
        };
        if uni.kind.is_none() {
            let Some((kind, rest)) = varint::read(&uni.input) else {
                if fin {
                    self.unis.remove(&id);
                }
                return;
            };
            let used = uni.input.len() - rest.len();
            uni.input.drain(..used);
            uni.kind = match kind {
                0x00 if self.peer_control_seen => return self.fail(error::STREAM_CREATION_ERROR),
                0x00 => {
                    self.peer_control_seen = true;
                    Some(UniKind::Control)
                }
                0x02 | 0x03 => Some(UniKind::Qpack),
                // Only servers push.
                0x01 => return self.fail(error::STREAM_CREATION_ERROR),
                _ => {
                    // A type this server does not know: decline it.
                    let _ = self.quic.stream_stop(id, error::STREAM_CREATION_ERROR);
                    self.unis.remove(&id);
                    return;
                }
            };
        }
        if fin {
            // The control and QPACK streams must stay open.
            return self.fail(error::CLOSED_CRITICAL_STREAM);
        }
        if uni.kind == Some(UniKind::Qpack) {
            uni.input.clear();
            return;
        }
        // Control frames.
        let mut at = 0;
        let mut failure = None;
        while let Some((kind, len, header)) = frame_header(uni.input.get(at..).unwrap_or(&[])) {
            if len > MAX_CONTROL_FRAME {
                failure = Some(error::EXCESSIVE_LOAD);
                break;
            }
            let Some(payload) = uni.input.get(at + header..at + header + len as usize) else {
                break;
            };
            if !self.peer_settings_seen && kind != frame::SETTINGS {
                failure = Some(error::MISSING_SETTINGS);
                break;
            }
            match kind {
                frame::SETTINGS if self.peer_settings_seen => {
                    failure = Some(error::FRAME_UNEXPECTED);
                }
                frame::SETTINGS => {
                    self.peer_settings_seen = true;
                    let mut settings = payload;
                    while !settings.is_empty() {
                        let pair = varint::read(settings)
                            .and_then(|(id, rest)| Some((id, varint::read(rest)?.1)));
                        let Some((id, rest)) = pair else {
                            failure = Some(error::FRAME_ERROR);
                            break;
                        };
                        // Settings that exist only in HTTP/2.
                        if (0x02..=0x05).contains(&id) {
                            failure = Some(error::SETTINGS_ERROR);
                        }
                        settings = rest;
                    }
                }
                frame::DATA | frame::HEADERS | frame::PUSH_PROMISE => {
                    failure = Some(error::FRAME_UNEXPECTED);
                }
                // HTTP/2 frame types that HTTP/3 has no use for.
                0x02 | 0x06 | 0x08 | 0x09 => failure = Some(error::FRAME_UNEXPECTED),
                // GOAWAY, MAX_PUSH_ID, CANCEL_PUSH and unknown types need
                // nothing from a server that never pushes.
                _ => {}
            }
            if failure.is_some() {
                break;
            }
            at += header + len as usize;
        }
        uni.input.drain(..at.min(uni.input.len()));
        if let Some(code) = failure {
            self.fail(code);
        }
    }

    // ----- Request streams -----

    /// Read what has arrived on a request stream and act on it.
    fn pump_request(&mut self, id: u64, streamed: &mut Streamed<'_>) {
        // Streams need not become readable in the order they were opened.
        let fresh = !self.requests.contains_key(&id);
        if fresh {
            self.highest_request = Some(self.highest_request.map_or(id, |h| h.max(id)));
            if self.refuse_from.is_some_and(|from| id >= from) {
                let _ = self.quic.stream_reset(id, error::REQUEST_REJECTED);
                let _ = self.quic.stream_stop(id, error::REQUEST_REJECTED);
                return;
            }
            self.requests.insert(id, Request::new(self.now));
            self.expect();
        }
        loop {
            let Some(request) = self.requests.get_mut(&id) else {
                return;
            };
            if request.ended || request.inbox.len() >= INBOX_HIGH_WATER {
                return;
            }
            if request.recv == Recv::Discard {
                request.input.clear();
            }
            let (n, fin) = match self.quic.stream_read(id, &mut request.input) {
                Ok(read) => read,
                Err(StreamError::Reset(_)) => {
                    let _ = self.quic.stream_reset(id, error::REQUEST_CANCELLED);
                    return self.abandon(id);
                }
                Err(_) => {
                    // A late event for a stream that is finished with.
                    if fresh {
                        self.requests.remove(&id);
                    }
                    return;
                }
            };
            if let Err(code) = self.parse_request_frames(id, streamed) {
                return self.fail(code);
            }
            if fin {
                self.end_of_request(id);
                return;
            }
            if n == 0 {
                return;
            }
        }
    }

    /// Parse the frames in a request's input. An error is a connection
    /// error; stream errors are dealt with inside.
    fn parse_request_frames(&mut self, id: u64, streamed: &mut Streamed<'_>) -> Result<(), u64> {
        let mut at = 0;
        loop {
            let Some(request) = self.requests.get_mut(&id) else {
                return Ok(());
            };
            let available = request.input.len() - at;
            if request.recv == Recv::Discard {
                at = request.input.len();
                break;
            }
            if request.skip_left > 0 {
                let n = request.skip_left.min(available as u64) as usize;
                request.skip_left -= n as u64;
                at += n;
                if request.skip_left > 0 {
                    break;
                }
                continue;
            }
            if request.data_left > 0 {
                let n = request.data_left.min(available as u64) as usize;
                if n == 0 {
                    break;
                }
                request.data_left -= n as u64;
                let (from, to) = (at, at + n);
                at = to;
                self.on_body(id, from, to);
                continue;
            }
            let Some((kind, len, header)) = frame_header(request.input.get(at..).unwrap_or(&[]))
            else {
                break;
            };
            match kind {
                frame::DATA => {
                    if request.recv != Recv::Body {
                        return Err(error::FRAME_UNEXPECTED);
                    }
                    at += header;
                    request.data_left = len;
                }
                frame::HEADERS => {
                    if request.recv == Recv::Trailers {
                        return Err(error::FRAME_UNEXPECTED);
                    }
                    // Far beyond any head that would be accepted.
                    if len > 4 * self.config.max_header_list as u64 + 4096 {
                        return Err(error::EXCESSIVE_LOAD);
                    }
                    let end = at + header + len as usize;
                    if request.input.len() < end {
                        break;
                    }
                    let block = std::mem::take(&mut self.block);
                    let mut block = block;
                    block.clear();
                    block.extend_from_slice(request.input.get(at + header..end).unwrap_or(&[]));
                    at = end;
                    let result = if request.recv == Recv::Head {
                        self.on_head(id, &block, streamed)
                    } else {
                        request.recv = Recv::Trailers;
                        // Trailers are checked for well-formedness and
                        // otherwise not used.
                        qpack::decode(&block, &mut self.scratch, |_, _| {})
                            .map_err(|_| error::QPACK_DECOMPRESSION_FAILED)
                    };
                    self.block = block;
                    result?;
                }
                frame::CANCEL_PUSH
                | frame::SETTINGS
                | frame::PUSH_PROMISE
                | frame::GOAWAY
                | frame::MAX_PUSH_ID
                | 0x02
                | 0x06
                | 0x08
                | 0x09 => return Err(error::FRAME_UNEXPECTED),
                _ => {
                    at += header;
                    request.skip_left = len;
                }
            }
        }
        if let Some(request) = self.requests.get_mut(&id) {
            request.input.drain(..at.min(request.input.len()));
        }
        Ok(())
    }

    /// A request's head has arrived.
    fn on_head(&mut self, id: u64, block: &[u8], streamed: &mut Streamed<'_>) -> Result<(), u64> {
        let mut req = self.pool.pop().unwrap_or_default();
        req.clear();
        let mut parser = FieldParser::new(&mut req, &mut self.cookie, self.config.max_header_list);
        let decoded = qpack::decode(block, &mut self.scratch, |name, value| {
            parser.field(name, value);
        });
        let parsed = parser.finish();
        if decoded.is_err() {
            self.recycle(req);
            return Err(error::QPACK_DECOMPRESSION_FAILED);
        }
        let Some(request) = self.requests.get_mut(&id) else {
            return Ok(());
        };
        request.recv = Recv::Body;
        match parsed {
            Parsed::Malformed => {
                self.recycle(req);
                self.reset_request(id, error::MESSAGE_ERROR);
            }
            Parsed::Reject(status) => {
                self.recycle(req);
                self.refuse(id, status);
            }
            Parsed::Accept {
                content_length,
                expect_continue,
            } => {
                request.content_length = content_length;
                if streamed(&self.quic, &req) {
                    request.streaming = true;
                    request.delivered = true;
                    self.events.push_back(Event::Open(id, req));
                } else if content_length.is_some_and(|n| n > self.config.max_body as u64) {
                    self.recycle(req);
                    self.refuse(id, StatusCode::PAYLOAD_TOO_LARGE);
                    return Ok(());
                } else {
                    request.collecting = Some(req);
                }
                if expect_continue {
                    self.send_head(id, StatusCode::CONTINUE, &HeaderList::new(), false);
                }
            }
        }
        Ok(())
    }

    /// Body bytes `from..to` of a request's input have arrived.
    fn on_body(&mut self, id: u64, from: usize, to: usize) {
        let max_body = self.config.max_body;
        let Some(request) = self.requests.get_mut(&id) else {
            return;
        };
        let data = request.input.get(from..to).unwrap_or(&[]);
        request.received += data.len() as u64;
        if request.content_length.is_some_and(|n| request.received > n) {
            return self.reset_request(id, error::MESSAGE_ERROR);
        }
        if request.streaming {
            request.inbox.extend_from_slice(data);
            if !std::mem::replace(&mut request.data_notified, true) {
                self.events.push_back(Event::Data(id));
            }
        } else if let Some(req) = request.collecting.as_mut() {
            if req.body().len() + data.len() > max_body {
                self.refuse(id, StatusCode::PAYLOAD_TOO_LARGE);
            } else {
                req.body_mut().extend_from_slice(data);
            }
        }
    }

    /// The client has finished its side of a request stream.
    fn end_of_request(&mut self, id: u64) {
        let Some(request) = self.requests.get_mut(&id) else {
            return;
        };
        request.ended = true;
        if request.recv == Recv::Discard {
            return self.remove_if_done(id);
        }
        let truncated = !request.input.is_empty() || request.data_left > 0 || request.skip_left > 0;
        if request.recv == Recv::Head || truncated {
            return self.reset_request(id, error::REQUEST_INCOMPLETE);
        }
        if request
            .content_length
            .is_some_and(|n| n != request.received)
        {
            return self.reset_request(id, error::MESSAGE_ERROR);
        }
        if request.streaming {
            self.events.push_back(Event::End(id));
        } else if let Some(req) = request.collecting.take() {
            request.delivered = true;
            self.events.push_back(Event::Request(id, req));
        }
        self.remove_if_done(id);
    }

    /// Answer a request with an error status and ignore the rest of it.
    fn refuse(&mut self, id: u64, status: StatusCode) {
        if let Some(request) = self.requests.get_mut(&id) {
            if let Some(req) = request.collecting.take() {
                self.recycle(req);
            }
        }
        self.respond(id, Response::new(status), false);
    }

    fn remove_if_done(&mut self, id: u64) {
        let Some(request) = self.requests.get_mut(&id) else {
            return;
        };
        if !request.finished {
            return;
        }
        if !request.ended {
            // The response is complete; whatever the client still wants
            // to send is of no use.
            request.recv = Recv::Discard;
            request.ended = true;
            let _ = self.quic.stream_stop(id, error::NO_ERROR);
        }
        if let Some(request) = self.requests.remove(&id) {
            if let Some(req) = request.collecting {
                self.recycle(req);
            }
        }
        self.close_if_drained();
    }

    // ----- Responses -----

    /// Append a HEADERS frame to `out`: a response head when `status` is
    /// given, trailers otherwise.
    fn write_head(
        &mut self,
        out: &mut Vec<u8>,
        status: Option<StatusCode>,
        headers: &HeaderList,
        content_length: Option<usize>,
    ) {
        let mut block = std::mem::take(&mut self.block);
        block.clear();
        qpack::begin(&mut block);
        if let Some(status) = status {
            let code = status.as_u16();
            let digits = [
                b'0' + (code / 100 % 10) as u8,
                b'0' + (code / 10 % 10) as u8,
                b'0' + (code % 10) as u8,
            ];
            qpack::field(&mut block, b":status", &digits, false);
            if code >= 200 {
                qpack::field(&mut block, b"date", &self.date, false);
            }
        }
        if let Some(n) = content_length {
            let mut digits = [0u8; 20];
            qpack::field(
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
            if RESERVED.contains(&name_buf.as_slice()) {
                continue;
            }
            let sensitive = SENSITIVE.contains(&name_buf.as_slice());
            qpack::field(&mut block, &name_buf, value.as_bytes(), sensitive);
        }
        self.scratch = name_buf;
        write_frame_header(out, frame::HEADERS, block.len());
        out.extend_from_slice(&block);
        self.block = block;
    }

    /// Answer the request on stream `id`. Does nothing if the request is
    /// gone. With `head_only` (a HEAD request) the body is not sent.
    pub fn respond(&mut self, id: u64, response: Response, head_only: bool) {
        let Some(mut out) = self
            .requests
            .get_mut(&id)
            .map(|r| std::mem::take(&mut r.out))
        else {
            return;
        };
        let (status, headers, body) = response.into_parts();
        let content_length = (!status.is_bodyless()).then_some(body.len());
        let send_body = !head_only && !status.is_bodyless() && !body.is_empty();
        self.write_head(out.back(), Some(status), &headers, content_length);
        if send_body {
            write_frame_header(out.back(), frame::DATA, body.len());
        }
        if let Some(request) = self.requests.get_mut(&id) {
            request.out = out;
            if send_body {
                request.body = body;
            }
            request.finish = true;
            if !request.ended && !request.streaming {
                // An early answer: the rest of the request is not needed.
                request.recv = Recv::Discard;
            }
        }
        self.flush(id);
    }

    /// Begin a streamed response. With `end`, the head is the whole
    /// response.
    pub fn send_head(&mut self, id: u64, status: StatusCode, headers: &HeaderList, end: bool) {
        let Some(mut out) = self
            .requests
            .get_mut(&id)
            .map(|r| std::mem::take(&mut r.out))
        else {
            return;
        };
        self.write_head(out.back(), Some(status), headers, None);
        if let Some(request) = self.requests.get_mut(&id) {
            request.out = out;
            request.finish |= end;
        }
        self.flush(id);
    }

    /// Send body bytes of a streamed response, emptying `data`.
    pub fn send_data(&mut self, id: u64, data: &mut Vec<u8>) {
        if let Some(request) = self.requests.get_mut(&id).filter(|r| !r.finish) {
            if !data.is_empty() {
                let out = request.out.back();
                write_frame_header(out, frame::DATA, data.len());
                out.extend_from_slice(data);
            }
        }
        data.clear();
        self.flush(id);
    }

    /// Bytes of a streamed response not yet handed to QUIC, or `None` if
    /// the request is gone.
    #[must_use]
    pub fn buffered(&self, id: u64) -> Option<usize> {
        self.requests
            .get(&id)
            .filter(|request| !request.finish)
            .map(|request| request.out.len())
    }

    /// End a streamed response, with trailers if given.
    pub fn finish(&mut self, id: u64, trailers: Option<HeaderList>) {
        let Some(mut out) = self
            .requests
            .get_mut(&id)
            .map(|r| std::mem::take(&mut r.out))
        else {
            return;
        };
        if let Some(trailers) = trailers {
            self.write_head(out.back(), None, &trailers, None);
        }
        if let Some(request) = self.requests.get_mut(&id) {
            request.out = out;
            request.finish = true;
        }
        self.flush(id);
    }

    /// Abandon a request: its stream is reset.
    pub fn cancel(&mut self, id: u64) {
        if let Some(mut request) = self.requests.remove(&id) {
            request.delivered = false;
            if let Some(req) = request.collecting.take() {
                self.recycle(req);
            }
            let _ = self.quic.stream_reset(id, error::INTERNAL_ERROR);
            let _ = self.quic.stream_stop(id, error::INTERNAL_ERROR);
        }
        self.close_if_drained();
    }

    /// Move the body bytes of a streamed request that have arrived to the
    /// end of `into`.
    pub fn read(&mut self, id: u64, into: &mut Vec<u8>) {
        if let Some(request) = self.requests.get_mut(&id) {
            into.append(&mut request.inbox);
            request.data_notified = false;
        }
        // Reading made room: take more from QUIC.
        self.pump_request(id, &mut |_, _| false);
    }

    /// Hand QUIC as much of a response as it will take.
    fn flush(&mut self, id: u64) {
        let Some(request) = self.requests.get_mut(&id) else {
            return;
        };
        let mut failed = false;
        let mut taken = false;
        while !request.out.is_empty() {
            match self.quic.stream_write(id, request.out.bytes()) {
                Ok(0) => return self.stall(id, taken),
                Ok(n) => {
                    taken = true;
                    request.out.consume(n);
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            while request.body_sent < request.body.len() {
                let pending = request
                    .body
                    .as_bytes()
                    .get(request.body_sent..)
                    .unwrap_or(&[]);
                match self.quic.stream_write(id, pending) {
                    Ok(0) => return self.stall(id, taken),
                    Ok(n) => {
                        taken = true;
                        request.body_sent += n;
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
        }
        if failed {
            // The client stopped the stream, or the connection is gone.
            return self.abandon(id);
        }
        request.stalled = None;
        if request.finish && !request.finished {
            request.finished = true;
            request.body = Body::Empty;
            let _ = self.quic.stream_finish(id);
            self.remove_if_done(id);
        }
    }

    /// Notes that QUIC takes no more of a response for now, after it took
    /// some or not.
    fn stall(&mut self, id: u64, taken: bool) {
        let (now, unread) = (self.now, self.quic.stream_unacknowledged(id));
        if let Some(request) = self.requests.get_mut(&id) {
            if taken || request.stalled.is_none() {
                (request.stalled, request.unread) = (Some(now), unread);
                self.expect();
            }
        }
    }
}
