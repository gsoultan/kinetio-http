//! A WebSocket client (RFC 6455) over HTTP/1.1, on TCP or TLS.
//!
//! A [`WebSocketClient`] sends and receives at once: every method takes
//! `&self`, so one task can wait in [`WebSocketClient::recv`] while
//! another sends. Sends wait for each other, whole message by whole
//! message; only one task at a time should receive.
//!
//! It is for the places HTTP/2 can't go: a proxy that speaks HTTP/1.1
//! to the server behind it passes a WebSocket on, where it would turn a
//! long HTTP/2 stream into a request it can't carry.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::hash::{BuildHasher, Hasher};
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use kinetio::JoinHandle;
use kinetio_http_codec::h1::{encode_request_head, parse_response_head, ResponseFraming, Url};
use kinetio_http_codec::ws::{
    accept_key, base64_encode, close, close_payload, encode_masked_frame, parse_close,
    parse_server_header, Opcode,
};
use kinetio_http_core::{pool, HeaderList, Method, StatusCode};

use crate::client::{dial, fill, ClientError};
use crate::io::Io;
use crate::tls::{self, ClientConfig};

/// Largest message accepted unless [`WebSocketClient::set_max_message`]
/// says otherwise: 1 MiB.
pub const DEFAULT_MAX_MESSAGE: usize = 1024 * 1024;

/// The most a message goes out in one frame; a larger one is sent in
/// several, so that masking it takes no second copy of the whole.
const FRAME: usize = 1024 * 1024;

/// The largest response head read.
const MAX_HEAD: usize = 64 * 1024;

/// The most of a refusal's body kept.
const MAX_REFUSAL: usize = 64 * 1024;

/// How much is read at a time.
const READ: usize = 64 * 1024;

/// How much unread data the connection takes in before it waits for a
/// receive, unless the frame being received needs more.
const AHEAD: usize = 4 * 1024 * 1024;

/// A message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsMessage {
    /// Text, which the protocol requires to be UTF-8.
    Text(String),
    /// Bytes.
    Binary(Vec<u8>),
}

/// Why a WebSocket couldn't be opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum WsConnectError {
    /// No connection, or no answer that is HTTP/1.1.
    Client(ClientError),
    /// The server answered, but not by switching to WebSocket: its
    /// status, headers and the start of its body.
    Refused(StatusCode, HeaderList, Vec<u8>),
    /// The server switched, but without proving it read the handshake.
    BadHandshake,
}

impl std::fmt::Display for WsConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsConnectError::Client(error) => error.fmt(f),
            WsConnectError::Refused(status, _, _) => {
                write!(f, "the server answered HTTP {}", status.as_u16())
            }
            WsConnectError::BadHandshake => f.write_str("bad websocket handshake"),
        }
    }
}

impl std::error::Error for WsConnectError {}

impl From<ClientError> for WsConnectError {
    fn from(error: ClientError) -> WsConnectError {
        WsConnectError::Client(error)
    }
}

/// Why an open WebSocket stopped working.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WsError {
    /// The connection was lost without a closing handshake.
    Disconnected,
    /// The closing handshake has begun; nothing more can be sent.
    Closed,
    /// The server broke the protocol and was told so.
    Protocol,
    /// The server sent a text message that was not UTF-8.
    InvalidText,
    /// The server sent a message larger than the limit.
    TooBig,
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            WsError::Disconnected => "connection lost",
            WsError::Closed => "websocket is closing",
            WsError::Protocol => "websocket protocol error",
            WsError::InvalidText => "text message is not UTF-8",
            WsError::TooBig => "message too large",
        })
    }
}

impl std::error::Error for WsError {}

/// The message being put together.
#[derive(Default)]
struct Incoming {
    /// Its fragments so far.
    message: Vec<u8>,
    /// Whether it is text or binary.
    kind: Option<Opcode>,
}

/// What the task that reads the connection has read. It reads on its own
/// so that a receive cut short loses nothing: a read in flight owns its
/// buffer until it ends.
struct Inbound {
    /// When anything last came.
    heard: Instant,
    /// Bytes that are not yet a whole frame.
    buf: Vec<u8>,
    /// The connection has ended, or failed.
    ended: bool,
    /// How much `buf` should hold before the reader waits.
    want: usize,
    /// The receive waiting for more.
    receiver: Option<Waker>,
    /// The reader, waiting for room.
    reader: Option<Waker>,
}

/// Reads the connection into `inbound` until it ends.
async fn read_all(io: Rc<Io>, inbound: Rc<RefCell<Inbound>>) {
    let mut chunk = Vec::with_capacity(READ);
    loop {
        poll_fn(|cx| {
            let mut state = inbound.borrow_mut();
            if state.buf.len() >= state.want.max(AHEAD) {
                state.reader = Some(cx.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
        chunk.clear();
        let (read, back) = io.read(chunk).await;
        chunk = back;
        let mut state = inbound.borrow_mut();
        match read {
            Ok(n) if n > 0 => {
                state.buf.extend_from_slice(&chunk);
                state.heard = Instant::now();
            }
            _ => state.ended = true,
        }
        if let Some(waker) = state.receiver.take() {
            waker.wake();
        }
        if state.ended {
            return;
        }
    }
}

/// An open WebSocket to a server.
///
/// Dropping it closes the connection without a closing handshake; call
/// [`WebSocketClient::close`] to end it properly.
pub struct WebSocketClient {
    io: Rc<Io>,
    inbound: Rc<RefCell<Inbound>>,
    /// Reads the connection.
    reading: JoinHandle<()>,
    /// Taken by a receive while it runs, and put back when it ends or is
    /// dropped, so a receive cut short loses nothing.
    incoming: Cell<Incoming>,
    /// Held while a task writes: frames must not interleave.
    writing: Cell<bool>,
    waiters: RefCell<Vec<Waker>>,
    max_message: Cell<usize>,
    close_sent: Cell<bool>,
    closed: Cell<bool>,
    peer_close: RefCell<Option<(Option<u16>, String)>>,
    /// Where the next mask comes from.
    seed: Cell<u64>,
    protocol: Option<String>,
}

/// Releases the write lock.
struct Writing<'a>(&'a WebSocketClient);

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        self.0.writing.set(false);
        let waiters = std::mem::take(&mut *self.0.waiters.borrow_mut());
        waiters.into_iter().for_each(Waker::wake);
    }
}

impl Drop for WebSocketClient {
    fn drop(&mut self) {
        self.reading.abort();
    }
}

/// What a receive holds, given back to the socket when it ends.
struct Receiving<'a> {
    socket: &'a WebSocketClient,
    incoming: Incoming,
}

impl Drop for Receiving<'_> {
    fn drop(&mut self) {
        self.socket.incoming.set(std::mem::take(&mut self.incoming));
    }
}

/// What one frame did.
enum Frame {
    /// A fragment that doesn't end its message, or a pong.
    Partial,
    /// The last fragment of a message.
    Whole,
    Ping(Vec<u8>),
    Close((Option<u16>, String)),
    /// One the server may not send.
    Broken,
}

/// Takes a frame's payload into the message being put together.
fn take_frame(state: &mut Incoming, opcode: Opcode, fin: bool, payload: &[u8]) -> Frame {
    match opcode {
        Opcode::Ping => Frame::Ping(payload.to_vec()),
        Opcode::Pong => Frame::Partial,
        Opcode::Close => match parse_close(payload) {
            Ok((code, reason)) => Frame::Close((code, reason.to_owned())),
            Err(_) => Frame::Broken,
        },
        // A new message may not start inside another.
        Opcode::Text | Opcode::Binary if state.kind.is_some() => Frame::Broken,
        Opcode::Continuation if state.kind.is_none() => Frame::Broken,
        Opcode::Text | Opcode::Binary | Opcode::Continuation => {
            if opcode != Opcode::Continuation {
                state.kind = Some(opcode);
            }
            state.message.extend_from_slice(payload);
            if fin {
                Frame::Whole
            } else {
                Frame::Partial
            }
        }
    }
}

/// SplitMix64: masks need only be unpredictable to whoever the server
/// is talking to, which a per-process random seed is.
fn mix(seed: u64) -> (u64, u64) {
    let seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (seed, z ^ (z >> 31))
}

fn first_seed() -> u64 {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    if let Ok(since) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        hasher.write_u128(since.as_nanos());
    }
    hasher.finish()
}

/// Whether `value`, a comma-separated header, lists `token`.
fn lists(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|value| {
        value
            .split(',')
            .any(|item| item.trim().eq_ignore_ascii_case(token))
    })
}

impl WebSocketClient {
    /// Opens a WebSocket to `url` (`http://` or `https://`), sending
    /// `headers` with the handshake, such as `authorization` or
    /// `sec-websocket-protocol`. Over TLS it offers only HTTP/1.1, which
    /// a WebSocket needs. `limit` bounds connecting and the handshake.
    ///
    /// # Errors
    /// If no connection can be made, or the server doesn't switch to
    /// WebSocket, in which case [`WsConnectError::Refused`] says what it
    /// answered instead.
    pub async fn connect(
        url: &str,
        tls: Option<ClientConfig>,
        headers: &HeaderList,
        limit: Duration,
    ) -> Result<WebSocketClient, WsConnectError> {
        let opening = Self::open(url, tls, headers, limit);
        kinetio::time::timeout(limit, opening)
            .await
            .unwrap_or(Err(WsConnectError::Client(ClientError::TimedOut)))
    }

    async fn open(
        url: &str,
        tls: Option<ClientConfig>,
        headers: &HeaderList,
        limit: Duration,
    ) -> Result<WebSocketClient, WsConnectError> {
        let url = Url::parse(url).ok_or(ClientError::InvalidRequest("unusable URL"))?;
        let tls = if url.secure {
            let config = match tls {
                Some(config) => config,
                None => tls::system()?,
            };
            #[cfg(not(feature = "tls"))]
            config.absent();
            #[cfg(feature = "tls")]
            Some(
                config
                    .alpn(&[b"http/1.1"])
                    .map_err(|_| ClientError::InvalidRequest("bad ALPN protocol"))?,
            )
        } else {
            None
        };
        let io = dial(url.host, url.port, tls.as_ref(), None, limit).await?;

        let (seed, a) = mix(first_seed());
        let (seed, b) = mix(seed);
        let mut nonce = [0u8; 16];
        nonce
            .iter_mut()
            .zip(a.to_ne_bytes().into_iter().chain(b.to_ne_bytes()))
            .for_each(|(to, from)| *to = from);
        let mut key = Vec::with_capacity(24);
        base64_encode(&mut key, &nonce);
        let key = String::from_utf8(key).unwrap_or_default();

        let mut head = HeaderList::new();
        let invalid = |_| ClientError::InvalidRequest("invalid header");
        head.insert("upgrade", "websocket").map_err(invalid)?;
        head.insert("connection", "upgrade").map_err(invalid)?;
        head.insert("sec-websocket-version", "13")
            .map_err(invalid)?;
        head.insert("sec-websocket-key", key.clone())
            .map_err(invalid)?;
        for (name, value) in headers.iter() {
            head.insert(name.to_owned(), value.to_owned())
                .map_err(invalid)?;
        }
        let mut request = Vec::new();
        encode_request_head(
            &mut request,
            Method::Get,
            url.target,
            &url.authority(),
            &head,
            0,
        );
        let (written, _) = io.write_all(request).await;
        written.map_err(ClientError::Io)?;

        let mut buf = Vec::new();
        let mut answer = HeaderList::new();
        let head = loop {
            let parsed = parse_response_head(&buf, MAX_HEAD, false, |n, v| {
                let _ = answer.insert(n.to_owned(), v.to_owned());
            });
            match parsed {
                Ok(Some(head)) if head.status.as_u16() < 200 && head.status.as_u16() != 101 => {
                    buf.drain(..head.head_len);
                    answer = HeaderList::new();
                }
                Ok(Some(head)) => break head,
                Ok(None) => fill(&io, &mut buf).await.map_err(ClientError::Io)?,
                Err(_) => return Err(ClientError::InvalidResponse.into()),
            }
        };
        buf.drain(..head.head_len);
        if head.status != StatusCode::SWITCHING_PROTOCOLS {
            // Whatever of the body is here, or comes soon, says why.
            let want = match head.framing {
                ResponseFraming::Length(n) => n.min(MAX_REFUSAL),
                ResponseFraming::None => 0,
                _ => MAX_REFUSAL,
            };
            while buf.len() < want && fill(&io, &mut buf).await.is_ok() {}
            buf.truncate(want);
            return Err(WsConnectError::Refused(head.status, answer, buf));
        }
        if !lists(answer.get("upgrade"), "websocket")
            || answer.get("sec-websocket-accept").map(str::trim) != Some(accept_key(&key).as_str())
        {
            return Err(WsConnectError::BadHandshake);
        }
        let protocol = answer
            .get("sec-websocket-protocol")
            .map(|p| p.trim().to_owned());
        let io = Rc::new(io);
        let inbound = Rc::new(RefCell::new(Inbound {
            heard: Instant::now(),
            buf,
            ended: false,
            want: 0,
            receiver: None,
            reader: None,
        }));
        let reading = kinetio::spawn(read_all(io.clone(), inbound.clone()));
        Ok(WebSocketClient {
            io,
            inbound,
            reading,
            incoming: Cell::new(Incoming::default()),
            writing: Cell::new(false),
            waiters: RefCell::new(Vec::new()),
            max_message: Cell::new(DEFAULT_MAX_MESSAGE),
            close_sent: Cell::new(false),
            closed: Cell::new(false),
            peer_close: RefCell::new(None),
            seed: Cell::new(seed),
            protocol,
        })
    }

    /// The subprotocol the server chose, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Set the largest message accepted from the server. A larger one
    /// ends the connection with [`close::TOO_BIG`].
    pub fn set_max_message(&self, bytes: usize) {
        self.max_message.set(bytes);
    }

    /// When anything last came from the server, a part of a message or a
    /// ping included; the socket's opening before that. A quiet server can
    /// be told from one sending a large message slowly.
    #[must_use]
    pub fn last_heard(&self) -> Instant {
        self.inbound.borrow().heard
    }

    /// The status code and reason of the server's close frame, once
    /// [`WebSocketClient::recv`] has returned `Ok(None)`.
    #[must_use]
    pub fn close_reason(&self) -> Option<(Option<u16>, String)> {
        self.peer_close.borrow().clone()
    }

    /// Wait for the next message. `Ok(None)` means the server closed the
    /// connection in good order. Pings are answered here, so a socket
    /// that nobody receives on doesn't answer them.
    ///
    /// Dropping the future before it is done loses nothing: what arrived
    /// of a message is kept for the next call.
    ///
    /// # Errors
    /// If the connection was lost or the server broke the protocol; the
    /// socket is unusable afterwards.
    pub async fn recv(&self) -> Result<Option<WsMessage>, WsError> {
        let mut held = Receiving {
            socket: self,
            incoming: self.incoming.take(),
        };
        let state = &mut held.incoming;
        loop {
            if self.closed.get() {
                return Ok(None);
            }
            // What the next frame is, once all of it is here; the borrow
            // of what came ends before anything waits.
            let step = {
                let mut inbound = self.inbound.borrow_mut();
                let have = inbound.buf.len();
                match parse_server_header(&inbound.buf) {
                    Ok(None) => Err(Some(have)),
                    Err(_) => Err(None),
                    Ok(Some(header)) => {
                        let control = header.opcode.is_control();
                        let fits = usize::try_from(header.len).ok().filter(|&len| {
                            control
                                || state.message.len().saturating_add(len) <= self.max_message.get()
                        });
                        match fits {
                            None => Ok(Err(())),
                            Some(len) => {
                                let end = header.header_len.saturating_add(len);
                                if have < end {
                                    inbound.want = end;
                                    Err(Some(have))
                                } else {
                                    inbound.want = 0;
                                    let payload =
                                        inbound.buf.get(header.header_len..end).unwrap_or(&[]);
                                    let frame =
                                        take_frame(state, header.opcode, header.fin, payload);
                                    inbound.buf.drain(..end);
                                    pool::trim(&mut inbound.buf);
                                    if let Some(waker) = inbound.reader.take() {
                                        waker.wake();
                                    }
                                    Ok(Ok(frame))
                                }
                            }
                        }
                    }
                }
            };
            let frame = match step {
                Err(Some(have)) => {
                    self.more(have).await?;
                    continue;
                }
                Err(None) => return self.fail(close::PROTOCOL_ERROR, WsError::Protocol).await,
                Ok(Err(())) => return self.fail(close::TOO_BIG, WsError::TooBig).await,
                Ok(Ok(frame)) => frame,
            };
            match frame {
                Frame::Broken => return self.fail(close::PROTOCOL_ERROR, WsError::Protocol).await,
                Frame::Ping(data) => {
                    if !self.close_sent.get() {
                        self.send_frames(Opcode::Pong, &data).await?;
                    }
                }
                Frame::Close(said) => {
                    *self.peer_close.borrow_mut() = Some(said);
                    // Echo the server's code back, which completes the
                    // handshake, unless this is the answer to ours.
                    if !self.close_sent.get() {
                        let code = self
                            .peer_close
                            .borrow()
                            .as_ref()
                            .and_then(|(code, _)| *code);
                        self.send_close(code.unwrap_or(close::NORMAL), "").await;
                    }
                    self.closed.set(true);
                    return Ok(None);
                }
                Frame::Partial => {}
                Frame::Whole => {
                    let data = std::mem::take(&mut state.message);
                    return match state.kind.take() {
                        Some(Opcode::Text) => match String::from_utf8(data) {
                            Ok(text) => Ok(Some(WsMessage::Text(text))),
                            Err(_) => self.fail(close::INVALID_DATA, WsError::InvalidText).await,
                        },
                        _ => Ok(Some(WsMessage::Binary(data))),
                    };
                }
            }
        }
    }

    /// Waits until more than `have` bytes have come.
    async fn more(&self, have: usize) -> Result<(), WsError> {
        let more = poll_fn(|cx| {
            let mut inbound = self.inbound.borrow_mut();
            if inbound.buf.len() > have {
                Poll::Ready(true)
            } else if inbound.ended {
                Poll::Ready(false)
            } else {
                inbound.receiver = Some(cx.waker().clone());
                if let Some(waker) = inbound.reader.take() {
                    waker.wake();
                }
                Poll::Pending
            }
        })
        .await;
        if more {
            Ok(())
        } else {
            self.closed.set(true);
            Err(WsError::Disconnected)
        }
    }

    /// Send a message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send(&self, message: &WsMessage) -> Result<(), WsError> {
        match message {
            WsMessage::Text(text) => self.send_frames(Opcode::Text, text.as_bytes()).await,
            WsMessage::Binary(data) => self.send_frames(Opcode::Binary, data).await,
        }
    }

    /// Send a binary message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send_binary(&self, data: &[u8]) -> Result<(), WsError> {
        self.send_frames(Opcode::Binary, data).await
    }

    /// Send a ping carrying up to 125 bytes of `data`; more is cut off.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn ping(&self, data: &[u8]) -> Result<(), WsError> {
        let data = data.get(..data.len().min(125)).unwrap_or(&[]);
        self.send_frames(Opcode::Ping, data).await
    }

    /// Start the closing handshake with `code` (see [`close`]) and
    /// `reason`. The server's answer ends [`WebSocketClient::recv`].
    pub async fn close(&self, code: u16, reason: &str) {
        if !self.close_sent.get() && !self.closed.get() {
            self.send_close(code, reason).await;
        }
    }

    /// The next mask.
    fn mask(&self) -> [u8; 4] {
        let (seed, value) = mix(self.seed.get());
        self.seed.set(seed);
        (value as u32).to_ne_bytes()
    }

    /// Waits for the write lock.
    async fn lock(&self) -> Writing<'_> {
        poll_fn(|cx| {
            if self.writing.get() {
                self.waiters.borrow_mut().push(cx.waker().clone());
                Poll::Pending
            } else {
                self.writing.set(true);
                Poll::Ready(())
            }
        })
        .await;
        Writing(self)
    }

    /// Sends one message, in as many frames as it takes.
    async fn send_frames(&self, opcode: Opcode, payload: &[u8]) -> Result<(), WsError> {
        if self.closed.get() || self.close_sent.get() {
            return Err(WsError::Closed);
        }
        let _writing = self.lock().await;
        let mut pieces = payload.chunks(FRAME).peekable();
        let mut kind = opcode;
        let mut out = Vec::new();
        if pieces.peek().is_none() {
            encode_masked_frame(&mut out, kind, true, &[], self.mask());
            return self.write(out).await;
        }
        while let Some(piece) = pieces.next() {
            out.clear();
            encode_masked_frame(&mut out, kind, pieces.peek().is_none(), piece, self.mask());
            out = self.write_back(out).await?;
            kind = Opcode::Continuation;
        }
        Ok(())
    }

    async fn send_close(&self, code: u16, reason: &str) {
        self.close_sent.set(true);
        let mut payload = Vec::new();
        close_payload(&mut payload, code, reason);
        let mut out = Vec::new();
        encode_masked_frame(&mut out, Opcode::Close, true, &payload, self.mask());
        let _writing = self.lock().await;
        let _ = self.write(out).await;
    }

    async fn write(&self, out: Vec<u8>) -> Result<(), WsError> {
        self.write_back(out).await.map(drop)
    }

    /// Writes `out` whole and hands it back for the next frame.
    async fn write_back(&self, out: Vec<u8>) -> Result<Vec<u8>, WsError> {
        let (written, out) = self.io.write_all(out).await;
        match written {
            Ok(()) => Ok(out),
            Err(_) => {
                self.closed.set(true);
                Err(WsError::Disconnected)
            }
        }
    }

    /// Tell the server why the connection is ending, and end it.
    async fn fail<T>(&self, code: u16, error: WsError) -> Result<T, WsError> {
        if !self.close_sent.get() {
            self.send_close(code, "").await;
        }
        self.closed.set(true);
        Err(error)
    }
}

impl std::fmt::Debug for WebSocketClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketClient")
            .field("protocol", &self.protocol)
            .field("closed", &self.closed.get())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_differ() {
        let (seed, a) = mix(1);
        let (_, b) = mix(seed);
        assert_ne!(a, b);
    }

    #[test]
    fn header_lists() {
        assert!(lists(Some("keep-alive, Upgrade"), "upgrade"));
        assert!(!lists(Some("upgrades"), "upgrade"));
    }
}
