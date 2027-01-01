//! WebSocket (RFC 6455) over HTTP/1.1.
//!
//! A WebSocket starts as a streamed `GET`: route it with
//! [`routing::stream`](crate::routing::stream) and hand the pieces to
//! [`accept`].
//!
//! ```
//! use kinetio_http::routing::stream;
//! use kinetio_http::stream::{BodyReader, ResponseWriter};
//! use kinetio_http::{ws, Method, Request, Router};
//!
//! async fn echo(req: Request<'_>, body: BodyReader, response: ResponseWriter) {
//!     // A request that is not a WebSocket handshake has been answered
//!     // with an error by the time `accept` returns `None`.
//!     let Some(mut socket) = ws::accept(&req, body, response) else {
//!         return;
//!     };
//!     while let Ok(Some(message)) = socket.recv().await {
//!         if socket.send(&message).await.is_err() {
//!             break;
//!         }
//!     }
//! }
//!
//! let app = Router::new().route("/echo", stream(Method::Get, echo));
//! assert!(app.error().is_none());
//! ```
//!
//! Pings are answered and the closing handshake is completed inside
//! [`WebSocket::recv`], so a handler only sees messages.
//!
//! Browsers let any page open a WebSocket to any server and send the
//! user's cookies along. A handler that relies on cookies must check the
//! `origin` header itself before calling [`accept`].

use std::cell::{Cell, RefCell};
use std::task::Waker;
use std::time::{Duration, Instant};

use kinetio_http_codec::ws::{
    accept_key, encode_close, encode_frame, is_valid_key, parse_close, parse_header, unmask, Opcode,
};
use kinetio_http_core::{pool, HeaderList, Request, StatusCode, Version};
use kinetio_http_service::stream::{BodyReader, ResponseWriter};

pub use kinetio_http_codec::ws::close;

/// Largest message accepted unless [`WebSocket::set_max_message`] says
/// otherwise: 1 MiB.
pub const DEFAULT_MAX_MESSAGE: usize = 1024 * 1024;

/// How long [`WebSocket::close`] waits for the client to close in turn.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// A message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Text, which the protocol requires to be UTF-8.
    Text(String),
    /// Bytes.
    Binary(Vec<u8>),
}

/// Why a WebSocket stopped working.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The connection was lost without a closing handshake.
    Disconnected,
    /// The closing handshake has begun; nothing more can be sent.
    Closed,
    /// The client broke the protocol and was told so.
    Protocol,
    /// The client sent a text message that was not UTF-8.
    InvalidText,
    /// The client sent a message larger than the limit.
    TooBig,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Disconnected => "connection lost",
            Error::Closed => "websocket is closing",
            Error::Protocol => "websocket protocol error",
            Error::InvalidText => "text message is not UTF-8",
            Error::TooBig => "message too large",
        })
    }
}

impl std::error::Error for Error {}

/// Whether `value`, a comma-separated header, lists `token`.
fn lists(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|value| {
        value
            .split(',')
            .any(|item| item.trim().eq_ignore_ascii_case(token))
    })
}

/// Answer a WebSocket handshake and return the open socket.
///
/// If the request is not a valid handshake it is answered with an error
/// status and `None` is returned; the handler has nothing left to do.
#[must_use]
pub fn accept(req: &Request<'_>, body: BodyReader, response: ResponseWriter) -> Option<WebSocket> {
    accept_with_protocols(req, body, response, &[])
}

/// As [`accept`], also choosing a subprotocol: the first one the client
/// lists in `Sec-WebSocket-Protocol` that is among `supported`. With none
/// in common the socket opens without a subprotocol, and
/// [`WebSocket::protocol`] says so.
#[must_use]
pub fn accept_with_protocols(
    req: &Request<'_>,
    body: BodyReader,
    response: ResponseWriter,
    supported: &[&str],
) -> Option<WebSocket> {
    let refuse = |response: ResponseWriter, status: StatusCode| {
        let mut headers = HeaderList::new();
        if status == StatusCode::UPGRADE_REQUIRED {
            let _ = headers.insert("sec-websocket-version", "13");
            let _ = headers.insert("upgrade", "websocket");
            let _ = headers.insert("connection", "upgrade");
        }
        response.respond(status, headers);
        None
    };
    // WebSocket over HTTP/2 and HTTP/3 is a different handshake, which
    // is not offered; clients fall back to HTTP/1.1 by themselves.
    if req.version() != Version::Http11
        || !lists(req.header("upgrade"), "websocket")
        || !lists(req.header("connection"), "upgrade")
    {
        return refuse(response, StatusCode::UPGRADE_REQUIRED);
    }
    if req.header("sec-websocket-version").map(str::trim) != Some("13") {
        return refuse(response, StatusCode::UPGRADE_REQUIRED);
    }
    let Some(key) = req
        .header("sec-websocket-key")
        .map(str::trim)
        .filter(|key| is_valid_key(key))
    else {
        return refuse(response, StatusCode::BAD_REQUEST);
    };
    let protocol = req.header("sec-websocket-protocol").and_then(|offered| {
        offered
            .split(',')
            .map(str::trim)
            .find(|offered| supported.contains(offered))
    });

    let mut headers = HeaderList::new();
    let _ = headers.insert("upgrade", "websocket");
    let _ = headers.insert("connection", "upgrade");
    let _ = headers.insert("sec-websocket-accept", accept_key(key));
    if let Some(protocol) = protocol {
        let _ = headers.insert("sec-websocket-protocol", protocol.to_owned());
    }
    let mut response = response;
    response.send_head(StatusCode::SWITCHING_PROTOCOLS, headers);
    Some(WebSocket {
        reader: body,
        writer: response,
        inbuf: Vec::new(),
        out: Vec::new(),
        message: Vec::new(),
        kind: None,
        max_message: DEFAULT_MAX_MESSAGE,
        close_sent: false,
        closed: false,
        peer_close: None,
        protocol: protocol.map(str::to_owned),
    })
}

/// An open WebSocket.
///
/// Dropping it closes the connection without a closing handshake; call
/// [`WebSocket::close`] to end it properly.
#[derive(Debug)]
pub struct WebSocket {
    reader: BodyReader,
    writer: ResponseWriter,
    /// Bytes from the client that are not yet a whole frame.
    inbuf: Vec<u8>,
    /// The frame being sent.
    out: Vec<u8>,
    /// The fragments so far of the message being received.
    message: Vec<u8>,
    /// Whether that message is text or binary.
    kind: Option<Opcode>,
    max_message: usize,
    close_sent: bool,
    /// The connection is over: closed by handshake, or lost.
    closed: bool,
    peer_close: Option<(Option<u16>, String)>,
    protocol: Option<String>,
}

impl WebSocket {
    /// The subprotocol chosen by [`accept_with_protocols`].
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Set the largest message accepted from the client. A larger one
    /// ends the connection with [`close::TOO_BIG`].
    pub fn set_max_message(&mut self, bytes: usize) {
        self.max_message = bytes;
    }

    /// The status code and reason of the client's close frame, once
    /// [`WebSocket::recv`] has returned `Ok(None)`.
    #[must_use]
    pub fn close_reason(&self) -> Option<(Option<u16>, &str)> {
        self.peer_close
            .as_ref()
            .map(|(code, reason)| (*code, reason.as_str()))
    }

    /// Wait for the next message. `Ok(None)` means the client closed the
    /// connection in good order.
    ///
    /// # Errors
    /// If the connection was lost or the client broke the protocol; the
    /// socket is unusable afterwards.
    pub async fn recv(&mut self) -> Result<Option<Message>, Error> {
        loop {
            if self.closed {
                return Ok(None);
            }
            let header = match parse_header(&self.inbuf) {
                Ok(Some(header)) => header,
                Ok(None) => {
                    self.fill().await?;
                    continue;
                }
                Err(_) => return self.fail(close::PROTOCOL_ERROR, Error::Protocol).await,
            };
            let control = header.opcode.is_control();
            let fits = usize::try_from(header.len).ok().filter(|&len| {
                control || self.message.len().saturating_add(len) <= self.max_message
            });
            let Some(len) = fits else {
                return self.fail(close::TOO_BIG, Error::TooBig).await;
            };
            let end = header.header_len.saturating_add(len);
            if self.inbuf.len() < end {
                self.fill().await?;
                continue;
            }
            let payload = self
                .inbuf
                .get_mut(header.header_len..end)
                .unwrap_or(&mut []);
            unmask(payload, header.mask);

            let mut complete = false;
            let mut broken = false;
            match header.opcode {
                Opcode::Ping => {
                    self.out.clear();
                    encode_frame(&mut self.out, Opcode::Pong, true, payload);
                }
                Opcode::Pong => {}
                Opcode::Close => match parse_close(payload) {
                    Ok((code, reason)) => self.peer_close = Some((code, reason.to_owned())),
                    Err(_) => broken = true,
                },
                Opcode::Text | Opcode::Binary => {
                    // A new message may not start inside another.
                    broken = self.kind.is_some();
                    self.kind = Some(header.opcode);
                    self.message.extend_from_slice(payload);
                    complete = header.fin;
                }
                Opcode::Continuation => {
                    broken = self.kind.is_none();
                    self.message.extend_from_slice(payload);
                    complete = header.fin;
                }
            }
            self.inbuf.drain(..end);
            pool::trim(&mut self.inbuf);
            if broken {
                return self.fail(close::PROTOCOL_ERROR, Error::Protocol).await;
            }
            match header.opcode {
                Opcode::Ping if !self.close_sent => self.flush().await?,
                Opcode::Close => {
                    // Echo the client's code back, which completes the
                    // handshake, unless this is the answer to ours.
                    if !self.close_sent {
                        let code = self.peer_close.as_ref().and_then(|(code, _)| *code);
                        self.send_close(code.unwrap_or(close::NORMAL), "").await;
                    }
                    self.closed = true;
                    return Ok(None);
                }
                _ => {}
            }
            if complete {
                let data = std::mem::take(&mut self.message);
                return match self.kind.take() {
                    Some(Opcode::Text) => match String::from_utf8(data) {
                        Ok(text) => Ok(Some(Message::Text(text))),
                        Err(_) => self.fail(close::INVALID_DATA, Error::InvalidText).await,
                    },
                    _ => Ok(Some(Message::Binary(data))),
                };
            }
        }
    }

    /// Send a message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send(&mut self, message: &Message) -> Result<(), Error> {
        match message {
            Message::Text(text) => self.send_text(text).await,
            Message::Binary(data) => self.send_binary(data).await,
        }
    }

    /// Send a text message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send_text(&mut self, text: &str) -> Result<(), Error> {
        self.send_frame(Opcode::Text, text.as_bytes()).await
    }

    /// Send a binary message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), Error> {
        self.send_frame(Opcode::Binary, data).await
    }

    /// Send a ping carrying up to 125 bytes of `data`; more is cut off.
    /// The client's pong is absorbed by [`WebSocket::recv`], so a ping
    /// only shows that the connection still takes writes.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn ping(&mut self, data: &[u8]) -> Result<(), Error> {
        let data = data.get(..data.len().min(125)).unwrap_or(&[]);
        self.send_frame(Opcode::Ping, data).await
    }

    /// Close the connection with `code` (see [`close`]) and `reason`,
    /// and wait a few seconds for the client to close in turn. Messages
    /// that arrive meanwhile are discarded.
    pub async fn close(mut self, code: u16, reason: &str) {
        if !self.close_sent && !self.closed {
            self.send_close(code, reason).await;
        }
        let _ = kinetio_http_io::time::timeout(CLOSE_TIMEOUT, async {
            while let Ok(Some(_)) = self.recv().await {}
        })
        .await;
    }

    async fn send_frame(&mut self, opcode: Opcode, payload: &[u8]) -> Result<(), Error> {
        if self.closed || self.close_sent {
            return Err(Error::Closed);
        }
        self.out.clear();
        encode_frame(&mut self.out, opcode, true, payload);
        self.flush().await
    }

    async fn send_close(&mut self, code: u16, reason: &str) {
        self.close_sent = true;
        self.out.clear();
        encode_close(&mut self.out, code, reason);
        let _ = self.flush().await;
    }

    /// Write the frame in `out`.
    async fn flush(&mut self) -> Result<(), Error> {
        let sent = self.writer.write(&self.out).await;
        self.out.clear();
        pool::trim(&mut self.out);
        if sent.is_err() {
            self.closed = true;
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    /// Wait for more bytes from the client.
    async fn fill(&mut self) -> Result<(), Error> {
        match self.reader.read(&mut self.inbuf).await {
            Ok(n) if n > 0 => Ok(()),
            _ => {
                self.closed = true;
                Err(Error::Disconnected)
            }
        }
    }

    /// Tell the client why the connection is ending, and end it.
    async fn fail<T>(&mut self, code: u16, error: Error) -> Result<T, Error> {
        if !self.close_sent {
            self.send_close(code, "").await;
        }
        self.closed = true;
        Err(error)
    }
}

/// The most a message goes out in one frame from a [`SharedWebSocket`];
/// a larger one is sent in several, so that framing it takes no second
/// copy of the whole.
const FRAME: usize = 1024 * 1024;

impl WebSocket {
    /// Turn this socket into one that sends and receives at once: see
    /// [`SharedWebSocket`].
    #[must_use]
    pub fn into_shared(self) -> SharedWebSocket {
        SharedWebSocket {
            incoming: Cell::new(Incoming {
                reader: Some(self.reader),
                inbuf: self.inbuf,
                message: self.message,
                kind: self.kind,
            }),
            writer: Cell::new(Some(self.writer)),
            writing: Cell::new(false),
            waiters: RefCell::new(Vec::new()),
            max_message: Cell::new(self.max_message),
            close_sent: Cell::new(self.close_sent),
            closed: Cell::new(self.closed),
            peer_close: RefCell::new(self.peer_close),
            protocol: self.protocol,
            heard: Cell::new(Instant::now()),
        }
    }
}

/// What has come from the client and isn't a message yet.
#[derive(Default)]
struct Incoming {
    reader: Option<BodyReader>,
    inbuf: Vec<u8>,
    message: Vec<u8>,
    kind: Option<Opcode>,
}

/// An open WebSocket whose methods take `&self`, so that one task can
/// wait in [`SharedWebSocket::recv`] while others send. Sends wait for
/// each other, whole message by whole message; only one task at a time
/// should receive. Made by [`WebSocket::into_shared`].
///
/// Dropping it closes the connection without a closing handshake; call
/// [`SharedWebSocket::close`] to end it properly.
pub struct SharedWebSocket {
    /// Taken by a receive while it runs, and put back when it ends or is
    /// dropped, so a receive cut short loses nothing.
    incoming: Cell<Incoming>,
    /// Taken by a send while it writes, and put back the same way.
    writer: Cell<Option<ResponseWriter>>,
    writing: Cell<bool>,
    waiters: RefCell<Vec<Waker>>,
    max_message: Cell<usize>,
    close_sent: Cell<bool>,
    closed: Cell<bool>,
    peer_close: RefCell<Option<(Option<u16>, String)>>,
    protocol: Option<String>,
    /// When anything last came from the client.
    heard: Cell<Instant>,
}

/// The write lock, with the writer taken out for its time.
struct Writing<'a> {
    socket: &'a SharedWebSocket,
    writer: Option<ResponseWriter>,
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        if let Some(writer) = self.writer.take() {
            self.socket.writer.set(Some(writer));
        }
        self.socket.writing.set(false);
        let waiters = std::mem::take(&mut *self.socket.waiters.borrow_mut());
        waiters.into_iter().for_each(Waker::wake);
    }
}

/// What a receive holds, given back to the socket when it ends.
struct Receiving<'a> {
    socket: &'a SharedWebSocket,
    incoming: Incoming,
}

impl Drop for Receiving<'_> {
    fn drop(&mut self) {
        self.socket.incoming.set(std::mem::take(&mut self.incoming));
    }
}

impl std::fmt::Debug for SharedWebSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedWebSocket")
            .field("protocol", &self.protocol)
            .field("closed", &self.closed.get())
            .finish_non_exhaustive()
    }
}

impl SharedWebSocket {
    /// The subprotocol chosen by [`accept_with_protocols`].
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Set the largest message accepted from the client. A larger one
    /// ends the connection with [`close::TOO_BIG`].
    pub fn set_max_message(&self, bytes: usize) {
        self.max_message.set(bytes);
    }

    /// The status code and reason of the client's close frame, once
    /// [`SharedWebSocket::recv`] has returned `Ok(None)`.
    #[must_use]
    pub fn close_reason(&self) -> Option<(Option<u16>, String)> {
        self.peer_close.borrow().clone()
    }

    /// When anything last came from the client, a part of a message or a
    /// pong included, as a receive read it; the socket's start before
    /// that. A quiet client can be told from one sending a large message
    /// slowly.
    #[must_use]
    pub fn last_heard(&self) -> Instant {
        self.heard.get()
    }

    /// Wait for the next message. `Ok(None)` means the client closed the
    /// connection in good order. Pings are answered here.
    ///
    /// Dropping the future before it is done loses nothing: what arrived
    /// of a message is kept for the next call.
    ///
    /// # Errors
    /// If the connection was lost or the client broke the protocol; the
    /// socket is unusable afterwards.
    pub async fn recv(&self) -> Result<Option<Message>, Error> {
        let mut held = Receiving {
            socket: self,
            incoming: self.incoming.take(),
        };
        let state = &mut held.incoming;
        loop {
            if self.closed.get() {
                return Ok(None);
            }
            let header = match parse_header(&state.inbuf) {
                Ok(Some(header)) => header,
                Ok(None) => {
                    self.fill(state).await?;
                    continue;
                }
                Err(_) => return self.fail(close::PROTOCOL_ERROR, Error::Protocol).await,
            };
            let control = header.opcode.is_control();
            let fits = usize::try_from(header.len).ok().filter(|&len| {
                control || state.message.len().saturating_add(len) <= self.max_message.get()
            });
            let Some(len) = fits else {
                return self.fail(close::TOO_BIG, Error::TooBig).await;
            };
            let end = header.header_len.saturating_add(len);
            if state.inbuf.len() < end {
                state.inbuf.reserve(end - state.inbuf.len());
                self.fill(state).await?;
                continue;
            }
            let payload = state
                .inbuf
                .get_mut(header.header_len..end)
                .unwrap_or(&mut []);
            unmask(payload, header.mask);
            let payload = &*payload;

            let mut complete = false;
            let mut broken = false;
            let mut pong = None;
            match header.opcode {
                Opcode::Ping => pong = Some(payload.to_vec()),
                Opcode::Pong => {}
                Opcode::Close => match parse_close(payload) {
                    Ok((code, reason)) => {
                        *self.peer_close.borrow_mut() = Some((code, reason.to_owned()));
                    }
                    Err(_) => broken = true,
                },
                Opcode::Text | Opcode::Binary => {
                    broken = state.kind.is_some();
                    state.kind = Some(header.opcode);
                    state.message.extend_from_slice(payload);
                    complete = header.fin;
                }
                Opcode::Continuation => {
                    broken = state.kind.is_none();
                    state.message.extend_from_slice(payload);
                    complete = header.fin;
                }
            }
            state.inbuf.drain(..end);
            pool::trim(&mut state.inbuf);
            if broken {
                return self.fail(close::PROTOCOL_ERROR, Error::Protocol).await;
            }
            if let Some(data) = pong {
                if !self.close_sent.get() {
                    self.send_frames(Opcode::Pong, &data).await?;
                }
            }
            if header.opcode == Opcode::Close {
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
            if complete {
                let data = std::mem::take(&mut state.message);
                return match state.kind.take() {
                    Some(Opcode::Text) => match String::from_utf8(data) {
                        Ok(text) => Ok(Some(Message::Text(text))),
                        Err(_) => self.fail(close::INVALID_DATA, Error::InvalidText).await,
                    },
                    _ => Ok(Some(Message::Binary(data))),
                };
            }
        }
    }

    /// Send a message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send(&self, message: &Message) -> Result<(), Error> {
        match message {
            Message::Text(text) => self.send_frames(Opcode::Text, text.as_bytes()).await,
            Message::Binary(data) => self.send_frames(Opcode::Binary, data).await,
        }
    }

    /// Send a binary message.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn send_binary(&self, data: &[u8]) -> Result<(), Error> {
        self.send_frames(Opcode::Binary, data).await
    }

    /// Send a ping carrying up to 125 bytes of `data`; more is cut off.
    /// It keeps a quiet connection open through proxies that close idle
    /// ones.
    ///
    /// # Errors
    /// If the connection is closing or lost.
    pub async fn ping(&self, data: &[u8]) -> Result<(), Error> {
        let data = data.get(..data.len().min(125)).unwrap_or(&[]);
        self.send_frames(Opcode::Ping, data).await
    }

    /// Start the closing handshake with `code` (see [`close`]) and
    /// `reason`. The client's answer ends [`SharedWebSocket::recv`].
    pub async fn close(&self, code: u16, reason: &str) {
        if !self.close_sent.get() && !self.closed.get() {
            self.send_close(code, reason).await;
        }
    }

    /// Waits for the write lock.
    async fn lock(&self) -> Writing<'_> {
        std::future::poll_fn(|cx| {
            if self.writing.get() {
                self.waiters.borrow_mut().push(cx.waker().clone());
                std::task::Poll::Pending
            } else {
                self.writing.set(true);
                std::task::Poll::Ready(())
            }
        })
        .await;
        Writing {
            socket: self,
            writer: self.writer.take(),
        }
    }

    async fn send_frames(&self, opcode: Opcode, payload: &[u8]) -> Result<(), Error> {
        if self.closed.get() || self.close_sent.get() {
            return Err(Error::Closed);
        }
        let mut writing = self.lock().await;
        let mut out = Vec::new();
        let mut pieces = payload.chunks(FRAME).peekable();
        if pieces.peek().is_none() {
            encode_frame(&mut out, opcode, true, &[]);
            return self.write(&mut writing, &out).await;
        }
        let mut kind = opcode;
        while let Some(piece) = pieces.next() {
            out.clear();
            encode_frame(&mut out, kind, pieces.peek().is_none(), piece);
            self.write(&mut writing, &out).await?;
            kind = Opcode::Continuation;
        }
        Ok(())
    }

    async fn send_close(&self, code: u16, reason: &str) {
        self.close_sent.set(true);
        let mut out = Vec::new();
        encode_close(&mut out, code, reason);
        let mut writing = self.lock().await;
        let _ = self.write(&mut writing, &out).await;
    }

    async fn write(&self, writing: &mut Writing<'_>, frame: &[u8]) -> Result<(), Error> {
        let sent = match writing.writer.as_mut() {
            Some(writer) => writer.write(frame).await.is_ok(),
            None => false,
        };
        if !sent {
            self.closed.set(true);
            return Err(Error::Disconnected);
        }
        Ok(())
    }

    /// Wait for more bytes from the client.
    async fn fill(&self, state: &mut Incoming) -> Result<(), Error> {
        let read = match state.reader.as_mut() {
            Some(reader) => reader.read(&mut state.inbuf).await,
            None => Ok(0),
        };
        match read {
            Ok(n) if n > 0 => {
                self.heard.set(Instant::now());
                Ok(())
            }
            _ => {
                self.closed.set(true);
                Err(Error::Disconnected)
            }
        }
    }

    /// Tell the client why the connection is ending, and end it.
    async fn fail<T>(&self, code: u16, error: Error) -> Result<T, Error> {
        if !self.close_sent.get() {
            self.send_close(code, "").await;
        }
        self.closed.set(true);
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc_handshake_example() {
        // RFC 6455 section 1.3.
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn header_lists() {
        assert!(lists(Some("keep-alive, Upgrade"), "upgrade"));
        assert!(lists(Some("WebSocket"), "websocket"));
        assert!(!lists(Some("upgrades"), "upgrade"));
        assert!(!lists(None, "upgrade"));
    }
}
