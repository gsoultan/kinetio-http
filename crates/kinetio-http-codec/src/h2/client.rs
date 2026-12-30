//! The client side of one HTTP/2 connection as a sans-I/O state machine
//! (RFC 9113).
//!
//! Requests are opened with [`ClientConnection::open`] and their bodies
//! fed in with [`ClientConnection::send_data`]; bytes for the server come
//! out of [`ClientConnection::transmit`]. Bytes from the server go in
//! through [`ClientConnection::receive`], and responses come out of
//! [`ClientConnection::poll_event`] in pieces: the head, body bytes to
//! [`ClientConnection::read`], the trailers and the end.

use std::collections::VecDeque;

use kinetio_http_core::{pool, HeaderList, Queue, StatusCode};

use super::frame::{
    self, flag, kind, setting, ErrorCode, FrameHeader, DEFAULT_MAX_FRAME, DEFAULT_WINDOW,
    HEADER_LEN, MAX_WINDOW, PREFACE,
};
use super::hpack::{Decoder, Encoder};

/// The dynamic table size the server may use for the headers it sends:
/// the default.
const HEADER_TABLE_SIZE: usize = 4096;

/// `transmit` stops adding DATA once this much is queued for one write.
const SEND_TARGET: usize = 64 * 1024;

/// Limits for a [`ClientConnection`].
#[derive(Clone, Copy, Debug)]
pub struct ClientConfig {
    /// How many bytes of one response body the server may send before the
    /// application reads them: the stream's flow-control window.
    pub stream_window: u32,
    /// The same for all responses together.
    pub connection_window: u32,
    /// Most bytes of one block of response headers or trailers, counted
    /// as received (compressed).
    pub max_header_block: usize,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            stream_window: 1 << 20,
            connection_window: 4 << 20,
            max_header_block: 64 * 1024,
        }
    }
}

/// Something that happened on a request.
#[derive(Debug)]
pub enum ClientEvent {
    /// The response head (an interim `1xx` head is not reported).
    Head(u32, StatusCode, HeaderList),
    /// More body bytes are waiting in [`ClientConnection::read`].
    Data(u32),
    /// The trailers, just before [`ClientEvent::End`].
    Trailers(u32, HeaderList),
    /// The server finished the response.
    End(u32),
    /// The request was reset, by the server or because the connection
    /// failed; nothing more will happen on it.
    Reset(u32, ErrorCode),
}

/// Why a request could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The server allows no more requests at once; wait for one to end.
    Busy,
    /// The connection is closing or has failed; use a new one.
    Closed,
}

/// The pseudo-headers of a request.
#[derive(Clone, Copy, Debug)]
pub struct RequestHead<'a> {
    /// The method, such as `POST`.
    pub method: &'a str,
    /// `http` or `https`.
    pub scheme: &'a str,
    /// The host and, if not the default, the port.
    pub authority: &'a str,
    /// The path and query.
    pub path: &'a str,
}

struct Stream {
    id: u32,
    send_window: i64,
    recv_window: i64,
    /// Body bytes read by the application, not yet returned to the
    /// server's window.
    unreleased: i64,
    inbox: Vec<u8>,
    /// Request body bytes not yet framed.
    queue: Queue,
    /// The application has given the whole request body.
    send_end: bool,
    /// Nothing more is sent: END_STREAM has been, or the server wants no
    /// more.
    send_closed: bool,
    got_head: bool,
    /// END_STREAM has been received.
    recv_closed: bool,
}

impl Stream {
    fn active(&self) -> bool {
        !(self.send_closed && self.recv_closed)
    }
}

/// The client side of one HTTP/2 connection.
pub struct ClientConnection {
    config: ClientConfig,
    streams: Vec<Stream>,
    next_id: u32,
    peer_max_streams: u32,
    peer_initial_window: i64,
    peer_max_frame: usize,
    conn_send_window: i64,
    conn_recv_window: i64,
    conn_unacked: i64,
    settings_seen: bool,
    /// The server sent GOAWAY: no new requests.
    closing: bool,
    /// A connection error: nothing more is sent but what is in `out`.
    failed: Option<ErrorCode>,
    decoder: Decoder,
    in_block: bool,
    block: Vec<u8>,
    block_stream: u32,
    block_end_stream: bool,
    out: Vec<u8>,
    events: VecDeque<ClientEvent>,
    hbuf: Vec<u8>,
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConnection")
            .field("streams", &self.streams.len())
            .field("closing", &self.closing)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl ClientConnection {
    /// A new connection. The preface and settings are already queued for
    /// [`ClientConnection::transmit`].
    #[must_use]
    pub fn new(config: ClientConfig) -> ClientConnection {
        let stream_window = i64::from(config.stream_window).clamp(DEFAULT_WINDOW, MAX_WINDOW);
        let conn_window = i64::from(config.connection_window).clamp(DEFAULT_WINDOW, MAX_WINDOW);
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(PREFACE);
        frame::write_settings(
            &mut out,
            &[
                (setting::ENABLE_PUSH, 0),
                (setting::INITIAL_WINDOW_SIZE, stream_window as u32),
                (
                    setting::MAX_HEADER_LIST_SIZE,
                    u32::try_from(config.max_header_block).unwrap_or(u32::MAX),
                ),
            ],
        );
        if conn_window > DEFAULT_WINDOW {
            frame::write_window_update(&mut out, 0, (conn_window - DEFAULT_WINDOW) as u32);
        }
        ClientConnection {
            config: ClientConfig {
                stream_window: stream_window as u32,
                ..config
            },
            streams: Vec::new(),
            next_id: 1,
            // Until the server says otherwise (RFC 9113 section 6.5.2).
            peer_max_streams: 100,
            peer_initial_window: DEFAULT_WINDOW,
            peer_max_frame: DEFAULT_MAX_FRAME,
            conn_send_window: DEFAULT_WINDOW,
            conn_recv_window: conn_window,
            conn_unacked: 0,
            settings_seen: false,
            closing: false,
            failed: None,
            decoder: Decoder::new(HEADER_TABLE_SIZE),
            in_block: false,
            block: Vec::new(),
            block_stream: 0,
            block_end_stream: false,
            out,
            events: VecDeque::new(),
            hbuf: Vec::new(),
        }
    }

    /// Start a request with `head` and `headers` (lowercase names; the
    /// connection-specific ones HTTP/2 forbids are left out). With
    /// `end_stream` the request has no body.
    ///
    /// # Errors
    /// If the server allows no more requests at once, or the connection
    /// can take no more.
    pub fn open<'h>(
        &mut self,
        head: &RequestHead<'_>,
        headers: impl IntoIterator<Item = (&'h str, &'h str)>,
        end_stream: bool,
    ) -> Result<u32, OpenError> {
        if self.closing || self.failed.is_some() || self.next_id > 0x7fff_ffff {
            return Err(OpenError::Closed);
        }
        if self.active() >= self.peer_max_streams as usize {
            return Err(OpenError::Busy);
        }
        let id = self.next_id;
        self.next_id += 2;
        let mut block = std::mem::take(&mut self.hbuf);
        block.clear();
        Encoder::field(&mut block, b":method", head.method.as_bytes(), false);
        Encoder::field(&mut block, b":scheme", head.scheme.as_bytes(), false);
        Encoder::field(&mut block, b":authority", head.authority.as_bytes(), false);
        Encoder::field(&mut block, b":path", head.path.as_bytes(), false);
        for (name, value) in headers {
            if matches!(
                name,
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "host"
            ) {
                continue;
            }
            let sensitive = matches!(name, "authorization" | "cookie");
            Encoder::field(&mut block, name.as_bytes(), value.as_bytes(), sensitive);
        }
        self.write_block(id, &block, end_stream);
        self.hbuf = block;
        self.streams.push(Stream {
            id,
            send_window: self.peer_initial_window,
            recv_window: i64::from(self.config.stream_window),
            unreleased: 0,
            inbox: Vec::new(),
            queue: Queue::default(),
            send_end: end_stream,
            send_closed: end_stream,
            got_head: false,
            recv_closed: false,
        });
        Ok(id)
    }

    /// Write a header block as HEADERS and as many CONTINUATION frames as
    /// the server's frame size needs.
    fn write_block(&mut self, id: u32, block: &[u8], end_stream: bool) {
        let mut chunks = block.chunks(self.peer_max_frame).peekable();
        let first = chunks.next().unwrap_or(&[]);
        let mut flags = if end_stream { flag::END_STREAM } else { 0 };
        if chunks.peek().is_none() {
            flags |= flag::END_HEADERS;
        }
        frame::write_header(&mut self.out, first.len(), kind::HEADERS, flags, id);
        self.out.extend_from_slice(first);
        while let Some(chunk) = chunks.next() {
            let flags = if chunks.peek().is_none() {
                flag::END_HEADERS
            } else {
                0
            };
            frame::write_header(&mut self.out, chunk.len(), kind::CONTINUATION, flags, id);
            self.out.extend_from_slice(chunk);
        }
    }

    fn find(&self, id: u32) -> Option<usize> {
        self.streams.iter().position(|s| s.id == id)
    }

    fn stream(&mut self, id: u32) -> Option<&mut Stream> {
        self.streams.iter_mut().find(|s| s.id == id)
    }

    /// Queue request body bytes on `id`, taking them from `data`.
    pub fn send_data(&mut self, id: u32, data: &mut Vec<u8>) {
        if let Some(s) = self.stream(id) {
            if !s.send_end && !s.send_closed {
                s.queue.append(data);
            }
        }
        data.clear();
    }

    /// The request body on `id` is complete.
    pub fn finish(&mut self, id: u32) {
        if let Some(s) = self.stream(id) {
            s.send_end = true;
        }
    }

    /// Request body bytes queued on `id` and not yet sent, or `None` if
    /// the stream is gone or the server wants no more of the request.
    #[must_use]
    pub fn buffered(&self, id: u32) -> Option<usize> {
        self.streams
            .iter()
            .find(|s| s.id == id && (s.send_end || !s.send_closed))
            .map(|s| s.queue.len())
    }

    /// Take the response body bytes that have arrived on `id`, appending
    /// them to `into`. Call [`ClientConnection::release`] once they have
    /// been used, so the server may send more.
    pub fn read(&mut self, id: u32, into: &mut Vec<u8>) {
        if let Some(s) = self.stream(id) {
            if into.is_empty() {
                std::mem::swap(into, &mut s.inbox);
            } else {
                into.append(&mut s.inbox);
            }
            pool::trim(&mut s.inbox);
        }
    }

    /// The application has used `n` body bytes of `id`.
    pub fn release(&mut self, id: u32, n: usize) {
        let window = i64::from(self.config.stream_window);
        let mut update = None;
        if let Some(s) = self.stream(id) {
            if s.recv_closed {
                return;
            }
            s.unreleased += n as i64;
            if s.unreleased >= window / 2 {
                update = Some(s.unreleased);
                s.recv_window += s.unreleased;
                s.unreleased = 0;
            }
        }
        if let Some(credit) = update {
            frame::write_window_update(&mut self.out, id, credit as u32);
        }
    }

    /// Forget `id`. If the exchange is not over, the server is told to
    /// stop with RST_STREAM.
    pub fn close(&mut self, id: u32) {
        let Some(idx) = self.find(id) else {
            return;
        };
        let s = self.streams.swap_remove(idx);
        if s.active() && self.failed.is_none() {
            frame::write_rst_stream(&mut self.out, id, ErrorCode::Cancel);
        }
    }

    /// Requests that have not finished in both directions.
    #[must_use]
    pub fn active(&self) -> usize {
        self.streams.iter().filter(|s| s.active()).count()
    }

    /// Whether new requests can be opened (the server may still refuse
    /// them as [`OpenError::Busy`]).
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.closing && self.failed.is_none() && self.next_id <= 0x7fff_ffff
    }

    /// The connection error, if the connection has failed.
    #[must_use]
    pub fn error(&self) -> Option<ErrorCode> {
        self.failed
    }

    /// The next thing that happened.
    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        self.events.pop_front()
    }

    /// Close the connection with GOAWAY: no more requests.
    pub fn go_away(&mut self) {
        if self.failed.is_none() && !self.closing {
            self.closing = true;
            frame::write_goaway(&mut self.out, 0, ErrorCode::NoError);
        }
    }

    /// Append the bytes to send to the server.
    pub fn transmit(&mut self, out: &mut Vec<u8>) {
        if out.is_empty() {
            std::mem::swap(out, &mut self.out);
        } else {
            out.append(&mut self.out);
        }
        if self.failed.is_some() {
            return;
        }
        loop {
            let mut progressed = false;
            for s in &mut self.streams {
                if out.len() >= SEND_TARGET {
                    break;
                }
                if s.send_closed {
                    continue;
                }
                let rest = s.queue.bytes();
                let allowed = s.send_window.min(self.conn_send_window).max(0) as usize;
                let n = rest.len().min(self.peer_max_frame).min(allowed);
                let drained = n == rest.len();
                if n == 0 && !(drained && s.send_end) {
                    continue;
                }
                let last = drained && s.send_end;
                let flags = if last { flag::END_STREAM } else { 0 };
                frame::write_header(out, n, kind::DATA, flags, s.id);
                out.extend_from_slice(rest.get(..n).unwrap_or(&[]));
                s.queue.consume(n);
                s.send_window -= n as i64;
                self.conn_send_window -= n as i64;
                s.send_closed = last;
                progressed = true;
            }
            if !progressed || out.len() >= SEND_TARGET {
                break;
            }
        }
        // Streams over in both directions whose events have all been
        // taken are kept until `close`, so the driver can still read them.
    }

    /// Whether `transmit` has something to send now.
    #[must_use]
    pub fn wants_write(&self) -> bool {
        if !self.out.is_empty() {
            return true;
        }
        if self.failed.is_some() {
            return false;
        }
        let window = self.conn_send_window > 0;
        self.streams.iter().any(|s| {
            !s.send_closed
                && ((s.send_end && s.queue.is_empty())
                    || (window && s.send_window > 0 && !s.queue.is_empty()))
        })
    }

    // ----- receiving ----------------------------------------------------

    /// Feed bytes from the server. Returns how many were used; the caller
    /// keeps the rest (an incomplete frame) and passes it again, with more
    /// bytes after it.
    pub fn receive(&mut self, data: &[u8]) -> usize {
        let mut pos = 0;
        while self.failed.is_none() {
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
            self.on_frame(header, payload);
        }
        if self.failed.is_some() {
            data.len()
        } else {
            pos
        }
    }

    /// The connection failed: tell the server, and end every request.
    fn fail(&mut self, code: ErrorCode) {
        if self.failed.is_some() {
            return;
        }
        let last = self.next_id.saturating_sub(2);
        frame::write_goaway(&mut self.out, last, code);
        self.failed = Some(code);
        self.in_block = false;
        self.cut_off(code, |_| true);
    }

    /// The connection was lost before the server finished.
    pub fn lost(&mut self) {
        if self.failed.is_none() {
            self.failed = Some(ErrorCode::Cancel);
            self.cut_off(ErrorCode::Cancel, |_| true);
        }
    }

    /// Nothing passes any more on the streams that `which` names. Where the
    /// response was still to come or is incomplete, that is a reset. A
    /// complete one is kept until [`close`](Self::close), since the
    /// application may not have read all of it yet: a server that has
    /// answered may well say that it wants no more of the request (RFC 9113
    /// section 8.1), or hang up.
    fn cut_off(&mut self, code: ErrorCode, which: impl Fn(u32) -> bool) {
        let events = &mut self.events;
        self.streams.retain_mut(|s| {
            if !which(s.id) {
                return true;
            }
            if s.recv_closed {
                s.send_closed = true;
                s.queue = Queue::default();
            } else {
                events.push_back(ClientEvent::Reset(s.id, code));
            }
            s.recv_closed
        });
    }

    fn stream_error(&mut self, id: u32, code: ErrorCode) {
        frame::write_rst_stream(&mut self.out, id, code);
        if let Some(idx) = self.find(id) {
            self.streams.swap_remove(idx);
            self.events.push_back(ClientEvent::Reset(id, code));
        }
    }

    /// Whether `id` names a stream this client has never opened.
    fn is_idle(&self, id: u32) -> bool {
        id % 2 == 0 || id >= self.next_id
    }

    fn on_frame(&mut self, h: FrameHeader, payload: &[u8]) {
        if !self.settings_seen && (h.kind != kind::SETTINGS || h.has(flag::ACK)) {
            return self.fail(ErrorCode::Protocol);
        }
        if self.in_block && (h.kind != kind::CONTINUATION || h.stream != self.block_stream) {
            return self.fail(ErrorCode::Protocol);
        }
        match h.kind {
            kind::DATA => self.on_data(h, payload),
            kind::HEADERS => self.on_headers(h, payload),
            kind::PRIORITY => {
                if h.stream == 0 {
                    self.fail(ErrorCode::Protocol);
                }
            }
            kind::RST_STREAM => {
                if h.stream == 0 || self.is_idle(h.stream) {
                    return self.fail(ErrorCode::Protocol);
                }
                let Ok(bytes) = <[u8; 4]>::try_from(payload) else {
                    return self.fail(ErrorCode::FrameSize);
                };
                let code = error_code(u32::from_be_bytes(bytes));
                self.cut_off(code, |id| id == h.stream);
            }
            kind::SETTINGS => self.on_settings(h, payload),
            // Push was turned off in our settings.
            kind::PUSH_PROMISE => self.fail(ErrorCode::Protocol),
            kind::PING => {
                if h.stream != 0 {
                    self.fail(ErrorCode::Protocol);
                } else if let Ok(data) = <&[u8; 8]>::try_from(payload) {
                    if !h.has(flag::ACK) {
                        frame::write_ping_ack(&mut self.out, data);
                    }
                } else {
                    self.fail(ErrorCode::FrameSize);
                }
            }
            kind::GOAWAY => {
                let Some(&[l0, l1, l2, l3, ..]) = payload.first_chunk::<8>() else {
                    return self.fail(ErrorCode::FrameSize);
                };
                if h.stream != 0 {
                    return self.fail(ErrorCode::Protocol);
                }
                self.closing = true;
                // Requests after the last one the server will process were
                // never seen there and are safe to retry.
                let last = u32::from_be_bytes([l0, l1, l2, l3]) & 0x7fff_ffff;
                self.cut_off(ErrorCode::RefusedStream, |id| id > last);
            }
            kind::WINDOW_UPDATE => self.on_window_update(h, payload),
            kind::CONTINUATION => self.on_continuation(h, payload),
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
                // A server may not send ENABLE_PUSH.
                setting::ENABLE_PUSH => return self.fail(ErrorCode::Protocol),
                setting::MAX_CONCURRENT_STREAMS => self.peer_max_streams = value,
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
                _ => {}
            }
        }
        self.settings_seen = true;
        frame::write_settings_ack(&mut self.out);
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
        let Some(s) = self.stream(h.stream) else {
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

    fn on_data(&mut self, h: FrameHeader, payload: &[u8]) {
        if h.stream == 0 || self.is_idle(h.stream) {
            return self.fail(ErrorCode::Protocol);
        }
        // The whole payload, padding included, counts against flow control,
        // whatever happens to the stream; the connection's share is
        // returned at once, since each stream's window bounds what waits.
        let len = payload.len() as i64;
        self.conn_recv_window -= len;
        if self.conn_recv_window < 0 {
            return self.fail(ErrorCode::FlowControl);
        }
        self.conn_unacked += len;
        if self.conn_unacked >= i64::from(self.config.connection_window) / 4 {
            let credit = self.conn_unacked;
            self.conn_unacked = 0;
            self.conn_recv_window += credit;
            frame::write_window_update(&mut self.out, 0, credit as u32);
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
        let id = h.stream;
        let end_stream = h.has(flag::END_STREAM);
        let Some(s) = self.streams.iter_mut().find(|s| s.id == id) else {
            // Closed here; the server had sent this before it knew.
            return;
        };
        if s.recv_closed {
            return self.stream_error(id, ErrorCode::StreamClosed);
        }
        if !s.got_head {
            return self.stream_error(id, ErrorCode::Protocol);
        }
        s.recv_window -= len;
        if s.recv_window < 0 {
            return self.stream_error(id, ErrorCode::FlowControl);
        }
        // Padding is not kept, so its share of the window is returned.
        s.unreleased += len - data.len() as i64;
        if !data.is_empty() {
            s.inbox.extend_from_slice(data);
            self.events.push_back(ClientEvent::Data(id));
        }
        if end_stream {
            s.recv_closed = true;
            self.events.push_back(ClientEvent::End(id));
        }
    }

    fn on_headers(&mut self, h: FrameHeader, payload: &[u8]) {
        let id = h.stream;
        if id == 0 || self.is_idle(id) {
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
            let Some(rest) = fragment.get(5..) else {
                return self.fail(ErrorCode::FrameSize);
            };
            fragment = rest;
        }
        let Some(len) = fragment.len().checked_sub(padding) else {
            return self.fail(ErrorCode::Protocol);
        };
        let fragment = fragment.get(..len).unwrap_or(&[]);
        self.block_stream = id;
        self.block_end_stream = h.has(flag::END_STREAM);
        if h.has(flag::END_HEADERS) {
            self.headers_complete(fragment);
        } else {
            self.block.clear();
            self.block.extend_from_slice(fragment);
            self.in_block = true;
        }
    }

    fn on_continuation(&mut self, h: FrameHeader, payload: &[u8]) {
        if !self.in_block {
            return self.fail(ErrorCode::Protocol);
        }
        if self.block.len() + payload.len() > self.config.max_header_block {
            return self.fail(ErrorCode::EnhanceYourCalm);
        }
        self.block.extend_from_slice(payload);
        if h.has(flag::END_HEADERS) {
            self.in_block = false;
            let block = std::mem::take(&mut self.block);
            self.headers_complete(&block);
            self.block = block;
        }
    }

    /// A whole header block has arrived for `block_stream`.
    fn headers_complete(&mut self, block: &[u8]) {
        let (id, end_stream) = (self.block_stream, self.block_end_stream);
        let mut status = None;
        let mut headers = HeaderList::new();
        let mut malformed = false;
        let mut pseudo_done = false;
        // The block is decoded even for a stream closed here, to keep the
        // table in step with the server's.
        let decoded = self.decoder.decode(block, |name, value| {
            if let Some(pseudo) = name.strip_prefix(b":") {
                if pseudo != b"status" || pseudo_done || status.is_some() {
                    malformed = true;
                }
                status = std::str::from_utf8(value)
                    .ok()
                    .filter(|v| v.len() == 3)
                    .and_then(|v| v.parse::<u16>().ok())
                    .and_then(StatusCode::from_u16);
                if status.is_none() {
                    malformed = true;
                }
            } else {
                pseudo_done = true;
                let (Ok(name), Ok(value)) = (std::str::from_utf8(name), std::str::from_utf8(value))
                else {
                    malformed = true;
                    return true;
                };
                if headers.insert(name.to_owned(), value.to_owned()).is_err() {
                    malformed = true;
                }
            }
            true
        });
        if decoded.is_err() {
            return self.fail(ErrorCode::Compression);
        }
        let Some(s) = self.streams.iter_mut().find(|s| s.id == id) else {
            return;
        };
        if s.recv_closed || malformed {
            let code = if s.recv_closed {
                ErrorCode::StreamClosed
            } else {
                ErrorCode::Protocol
            };
            return self.stream_error(id, code);
        }
        if s.got_head {
            // Trailers: no status, and they end the stream.
            if status.is_some() || !end_stream {
                return self.stream_error(id, ErrorCode::Protocol);
            }
            s.recv_closed = true;
            self.events.push_back(ClientEvent::Trailers(id, headers));
            self.events.push_back(ClientEvent::End(id));
            return;
        }
        let Some(status) = status else {
            return self.stream_error(id, ErrorCode::Protocol);
        };
        if status.as_u16() < 200 {
            // An interim response; the real one follows.
            if end_stream {
                self.stream_error(id, ErrorCode::Protocol);
            }
            return;
        }
        s.got_head = true;
        self.events
            .push_back(ClientEvent::Head(id, status, headers));
        if end_stream {
            s.recv_closed = true;
            self.events.push_back(ClientEvent::End(id));
        }
    }
}

fn error_code(code: u32) -> ErrorCode {
    match code {
        0 => ErrorCode::NoError,
        1 => ErrorCode::Protocol,
        3 => ErrorCode::FlowControl,
        4 => ErrorCode::SettingsTimeout,
        5 => ErrorCode::StreamClosed,
        6 => ErrorCode::FrameSize,
        7 => ErrorCode::RefusedStream,
        8 => ErrorCode::Cancel,
        9 => ErrorCode::Compression,
        10 => ErrorCode::Connect,
        11 => ErrorCode::EnhanceYourCalm,
        12 => ErrorCode::InadequateSecurity,
        13 => ErrorCode::Http11Required,
        // Unknown codes are treated as INTERNAL_ERROR (section 7).
        _ => ErrorCode::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Connection, Event};
    use super::*;
    use kinetio_http_core::Response;

    const HEAD: RequestHead<'static> = RequestHead {
        method: "POST",
        scheme: "http",
        authority: "localhost",
        path: "/echo",
    };

    /// Move bytes both ways until neither side has anything to say.
    fn shuttle(client: &mut ClientConnection, server: &mut Connection) {
        let (mut to_server, mut to_client) = (Vec::new(), Vec::new());
        for _ in 0..64 {
            client.transmit(&mut to_server);
            let used = server.receive_with(&to_server, 0, &mut |_| true);
            to_server.drain(..used);
            server.transmit(&mut to_client, 0);
            let used = client.receive(&to_client);
            to_client.drain(..used);
            if to_server.is_empty() && to_client.is_empty() && !client.wants_write() {
                break;
            }
        }
    }

    #[test]
    fn a_streamed_exchange_with_trailers() {
        let mut client = ClientConnection::new(ClientConfig::default());
        let mut server = Connection::new(Config::default(), 0);
        let id = client
            .open(&HEAD, [("content-type", "application/grpc")], false)
            .unwrap();
        let mut body = b"hello".to_vec();
        client.send_data(id, &mut body);
        client.finish(id);
        shuttle(&mut client, &mut server);

        let mut got = Vec::new();
        let mut ended = false;
        while let Some(event) = server.poll_event() {
            match event {
                Event::Open(req) => {
                    assert_eq!(req.stream, id);
                }
                Event::Data(s) => server.read(s, &mut got),
                Event::End(_) => ended = true,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!((got.as_slice(), ended), (&b"hello"[..], true));

        let mut head = HeaderList::new();
        head.insert("content-type", "application/grpc").unwrap();
        server.send_head(id, StatusCode::OK, &head, false, 0);
        let mut reply = vec![7u8; 40_000];
        server.send_data(id, &mut reply);
        let mut trailers = HeaderList::new();
        trailers.insert("grpc-status", "0").unwrap();
        server.finish(id, Some(trailers), 0);
        shuttle(&mut client, &mut server);

        let mut body = Vec::new();
        let mut saw = (false, false, false);
        while let Some(event) = client.poll_event() {
            match event {
                ClientEvent::Head(s, status, headers) => {
                    assert_eq!((s, status), (id, StatusCode::OK));
                    assert_eq!(headers.get("content-type"), Some("application/grpc"));
                    saw.0 = true;
                }
                ClientEvent::Data(s) => {
                    let before = body.len();
                    client.read(s, &mut body);
                    client.release(s, body.len() - before);
                }
                ClientEvent::Trailers(_, t) => {
                    assert_eq!(t.get("grpc-status"), Some("0"));
                    saw.1 = true;
                }
                ClientEvent::End(_) => saw.2 = true,
                ClientEvent::Reset(..) => panic!("reset"),
            }
        }
        assert_eq!(saw, (true, true, true));
        assert_eq!(body, vec![7u8; 40_000]);
        assert_eq!(client.active(), 0);
        client.close(id);
        assert_eq!(client.buffered(id), None);
    }

    #[test]
    fn bodies_larger_than_the_window_flow() {
        let mut client = ClientConnection::new(ClientConfig::default());
        let mut server = Connection::new(
            Config {
                max_body: 4 << 20,
                ..Config::default()
            },
            0,
        );
        let id = client.open(&HEAD, [], false).unwrap();
        let mut body = vec![1u8; 300_000];
        client.send_data(id, &mut body);
        client.finish(id);
        let mut got = Vec::new();
        for _ in 0..50 {
            shuttle(&mut client, &mut server);
            while let Some(event) = server.poll_event() {
                if let Event::Data(s) = event {
                    let before = got.len();
                    server.read(s, &mut got);
                    server.release(s, got.len() - before);
                }
            }
            if got.len() == 300_000 {
                break;
            }
        }
        assert_eq!(got.len(), 300_000);
    }

    /// What has arrived waits in the stream. Once it has been read, its
    /// memory is gone too, whether it was handed over or copied.
    #[test]
    fn a_large_message_leaves_no_room_behind() {
        const LARGE: usize = 8 << 20;
        let mut client = ClientConnection::new(ClientConfig {
            stream_window: 2 * LARGE as u32,
            connection_window: 2 * LARGE as u32,
            ..ClientConfig::default()
        });
        let mut server = Connection::new(
            Config {
                max_body: 2 * LARGE,
                ..Config::default()
            },
            0,
        );
        let held = |client: &ClientConnection, server: &Connection| {
            let stream = &client.streams[0];
            let ours = stream.inbox.capacity() + stream.queue.capacity();
            (ours, server.held(0))
        };
        let id = client.open(&HEAD, [], false).unwrap();
        shuttle(&mut client, &mut server);
        server.send_head(id, StatusCode::OK, &HeaderList::new(), false, 0);
        for mut got in [Vec::new(), vec![0]] {
            let before = got.len();
            client.send_data(id, &mut vec![1; LARGE]);
            server.send_data(id, &mut vec![2; LARGE]);
            for _ in 0..16 {
                shuttle(&mut client, &mut server);
            }
            let (ours, theirs) = held(&client, &server);
            assert!(ours >= LARGE && theirs >= LARGE, "{ours} {theirs}");

            let mut theirs = got.clone();
            server.read(id, &mut got);
            server.release(id, LARGE);
            client.read(id, &mut theirs);
            client.release(id, LARGE);
            assert_eq!((got.len(), theirs.len()), (before + LARGE, before + LARGE));
            let (ours, theirs) = held(&client, &server);
            assert!(ours <= 1 << 20 && theirs <= 1 << 20, "{ours} {theirs}");
        }
    }

    /// A complete answer is there to be read, whatever comes behind it.
    #[test]
    fn a_complete_answer_is_kept() {
        let ends: [fn(&mut ClientConnection); 3] = [
            // The server wants no more of the request: that is a reset.
            |_| {},
            ClientConnection::lost,
            // SETTINGS on a stream are a connection error.
            |client| {
                client.receive(&[0, 0, 0, kind::SETTINGS, 0, 0, 0, 0, 1]);
            },
        ];
        for (i, end) in ends.iter().enumerate() {
            let mut client = ClientConnection::new(ClientConfig::default());
            let mut server = Connection::new(Config::default(), 0);
            let answered = client.open(&HEAD, [], false).unwrap();
            let waiting = client.open(&HEAD, [], false).unwrap();
            client.send_data(answered, &mut b"a question".to_vec());
            if i > 0 {
                client.finish(answered);
            }
            shuttle(&mut client, &mut server);
            server.send_head(answered, StatusCode::OK, &HeaderList::new(), false, 0);
            server.send_data(answered, &mut b"the answer".to_vec());
            server.finish(answered, None, 0);
            shuttle(&mut client, &mut server);
            end(&mut client);

            let (mut ended, mut reset) = (Vec::new(), Vec::new());
            while let Some(event) = client.poll_event() {
                match event {
                    ClientEvent::End(id) => ended.push(id),
                    ClientEvent::Reset(id, _) => reset.push(id),
                    _ => {}
                }
            }
            assert_eq!(ended, [answered]);
            assert_eq!(reset, [waiting][..usize::from(i > 0)]);
            if i == 0 {
                assert_eq!(client.buffered(answered), None, "it wants no more");
            }
            let mut body = Vec::new();
            client.read(answered, &mut body);
            assert_eq!(body, b"the answer");

            // It is over then, and there is nothing to tell the server.
            assert_eq!(client.active(), usize::from(i == 0));
            let mut out = Vec::new();
            client.transmit(&mut out);
            out.clear();
            client.close(answered);
            client.transmit(&mut out);
            assert!(out.is_empty());
        }
    }

    #[test]
    fn a_whole_response_and_a_reset() {
        let mut client = ClientConnection::new(ClientConfig::default());
        let mut server = Connection::new(Config::default(), 0);
        let a = client.open(&HEAD, [], true).unwrap();
        let b = client.open(&HEAD, [], true).unwrap();
        shuttle(&mut client, &mut server);
        while server.poll_event().is_some() {}
        server.respond(a, Response::new(StatusCode::NOT_FOUND), false, 0);
        server.cancel(b, ErrorCode::RefusedStream);
        shuttle(&mut client, &mut server);
        let events: Vec<_> = std::iter::from_fn(|| client.poll_event()).collect();
        assert!(events.iter().any(
            |e| matches!(e, ClientEvent::Head(s, st, _) if *s == a && *st == StatusCode::NOT_FOUND)
        ));
        assert!(events
            .iter()
            .any(|e| matches!(e, ClientEvent::Reset(s, ErrorCode::RefusedStream) if *s == b)));
    }

    #[test]
    fn concurrency_limit_and_goaway() {
        let mut client = ClientConnection::new(ClientConfig::default());
        let mut server = Connection::new(
            Config {
                max_concurrent_streams: 1,
                ..Config::default()
            },
            0,
        );
        shuttle(&mut client, &mut server);
        let a = client.open(&HEAD, [], false).unwrap();
        assert_eq!(client.open(&HEAD, [], false), Err(OpenError::Busy));
        client.close(a);
        let _ = client.open(&HEAD, [], false).unwrap();
        server.go_away();
        shuttle(&mut client, &mut server);
        assert!(!client.is_open());
        assert_eq!(client.open(&HEAD, [], false), Err(OpenError::Closed));
    }
}
