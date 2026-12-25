//! One HTTP/1.1 client connection, driven by its owner, that allocates
//! nothing once its buffers have grown to the size of the traffic.
//!
//! [`Client`](crate::Client) is the convenient way to make requests: it
//! takes a URL, builds the request and hands back a response that owns
//! its body. That costs a few allocations per request. [`ClientConn`] is
//! the way to make the same requests with none: the caller writes the
//! whole request into a buffer it keeps, the connection reads the
//! response into a buffer it keeps, and the body is lent out until the
//! next exchange. A client library that keeps a few of these per core
//! (an SDK for one API, a proxy to one upstream) gets a request path
//! that does not touch the allocator.

use std::io;
use std::time::Duration;

use kinetio_http_codec::h1::{parse_response_head, ChunkDecoder, ResponseFraming, ResponseHead};
use kinetio_http_core::StatusCode;

use crate::client::{dial, fill, ClientError};
use crate::io::Io;
use crate::proxy::Proxy;
use crate::tls::ClientConfig;

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 16 * 1024;
/// What the read buffer is allowed to keep between exchanges. A larger
/// response grows it for as long as it takes, and it shrinks back to this
/// before the next one, so one large answer does not pin its size for the
/// life of the connection.
const KEEP: usize = 64 * 1024;
/// Largest response head accepted.
const MAX_HEAD: usize = 64 * 1024;

/// A response read by [`ClientConn::round_trip`]. The body stays in the
/// connection: see [`ClientConn::body`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnResponse {
    /// The final status (interim `1xx` responses are skipped).
    pub status: StatusCode,
    /// Whether the connection can carry another exchange.
    pub reusable: bool,
}

/// Why [`ClientConn::round_trip`] failed, and whether the request could
/// have reached the server.
#[derive(Debug)]
#[non_exhaustive]
pub struct ConnError {
    /// What went wrong.
    pub error: ClientError,
    /// True when the connection had carried an earlier exchange and
    /// failed before a single byte of this response arrived: the usual
    /// sign of a server that closed an idle connection as the request was
    /// written. The server may or may not have read the request, so only
    /// a request that is safe to repeat should be repeated on that basis.
    pub stale: bool,
    /// The status of the response, when its head had been read before
    /// the failure: a body too large to read still says what it was.
    pub status: Option<StatusCode>,
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for ConnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// One HTTP/1.1 connection, plain or TLS, for exchanges that allocate
/// nothing once it is warm.
///
/// The caller writes each request, head and body, into a `Vec<u8>` it
/// keeps and reuses; [`ClientConn::round_trip`] sends it, reads the whole
/// response into the connection's own buffer, and lends the body out
/// through [`ClientConn::body`] until the next exchange.
///
/// An exchange that does not finish (an error, or a future dropped part
/// way, by a timeout for instance) leaves the connection unusable: the
/// next `round_trip` fails at once rather than reading the tail of an
/// old response as the head of a new one. Drop it and dial again.
///
/// Like everything on a thread-per-core runtime it belongs to the core
/// that made it.
pub struct ClientConn {
    io: Io,
    /// Bytes read from the server.
    buf: Vec<u8>,
    /// A chunked body, decoded.
    chunked: Vec<u8>,
    /// Where the body is: in `buf` (`Some(start..end)`), or in `chunked`.
    body: Option<(usize, usize)>,
    /// Whether the last exchange finished and left the connection usable.
    usable: bool,
    /// Whether an exchange has completed on this connection.
    used: bool,
    /// What is still to come of a body that [`ClientConn::start`] left to
    /// be read in pieces, from `at` in `buf` and then from the socket.
    rest: Rest,
    at: usize,
    /// Whether the connection can be reused after that.
    keep: bool,
}

/// The unread part of a body.
#[derive(Clone, Copy, Debug)]
enum Rest {
    /// Nothing: it was read to its end.
    Done,
    /// Nobody knows: a read failed or was dropped, or no response is
    /// being read.
    Lost,
    Length(usize),
    Chunked(ChunkDecoder),
    UntilClose,
}

impl std::fmt::Debug for ClientConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConn")
            .field("tls", &self.io.is_tls())
            .field("usable", &self.usable)
            .finish_non_exhaustive()
    }
}

impl ClientConn {
    /// Connect to `host` on `port`, over TLS when `tls` is given (the
    /// certificate must name `host`), within `timeout`. A name is resolved
    /// on the blocking pool; an IP address is used as it is.
    ///
    /// # Errors
    /// [`ClientError::Resolve`], [`ClientError::Connect`],
    /// [`ClientError::Tls`] or [`ClientError::TimedOut`].
    pub async fn connect(
        host: &str,
        port: u16,
        tls: Option<&ClientConfig>,
        timeout: Duration,
    ) -> Result<ClientConn, ClientError> {
        let io = dial(host, port, tls, None, timeout).await?;
        Ok(ClientConn::new(io))
    }

    /// Connect as [`ClientConn::connect`] does, but through a tunnel that
    /// `proxy` opens with `CONNECT`; `timeout` covers that too. It is the
    /// proxy that resolves `host`.
    ///
    /// Many proxies open tunnels to port 443 only. A plain `http`
    /// request goes to the proxy itself instead: connect to its
    /// [`host`](Proxy::host) and [`port`](Proxy::port), put the whole
    /// URL in the request line, and add its
    /// [`authorization`](Proxy::authorization).
    ///
    /// # Errors
    /// [`ClientError::Proxy`] if the proxy refuses; otherwise as
    /// [`ClientConn::connect`].
    pub async fn connect_via(
        proxy: &Proxy,
        host: &str,
        port: u16,
        tls: Option<&ClientConfig>,
        timeout: Duration,
    ) -> Result<ClientConn, ClientError> {
        let io = dial(host, port, tls, Some(proxy), timeout).await?;
        Ok(ClientConn::new(io))
    }

    fn new(io: Io) -> ClientConn {
        ClientConn {
            io,
            buf: Vec::with_capacity(MIN_READ),
            chunked: Vec::new(),
            body: None,
            usable: true,
            used: false,
            rest: Rest::Lost,
            at: 0,
            keep: false,
        }
    }

    /// Whether the connection can carry another exchange.
    #[must_use]
    pub fn is_reusable(&self) -> bool {
        self.usable
    }

    /// The body of the last response, until the next exchange. Empty
    /// after a failed one.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        match self.body {
            Some((start, end)) => self.buf.get(start..end).unwrap_or(&[]),
            None => &self.chunked,
        }
    }

    /// Send `request`, a complete HTTP/1.1 request (head and body), and
    /// read the response.
    ///
    /// `on_header` sees each header of the final response, name and
    /// value, before this returns. `head` says the request was a `HEAD`,
    /// whose response has no body whatever its headers say. A body
    /// longer than `max_body` fails with [`ClientError::TooLarge`] as
    /// soon as that is known, without reading the rest.
    ///
    /// The request buffer is lent to the socket and handed back, so its
    /// capacity is kept for the next request; its contents are left as
    /// they were.
    ///
    /// # Errors
    /// [`ClientError::InvalidRequest`] if the connection is no longer
    /// usable; otherwise [`ClientError::Io`],
    /// [`ClientError::InvalidResponse`] or [`ClientError::TooLarge`],
    /// with [`ConnError::stale`] saying whether it looked like an idle
    /// connection the server had already closed.
    pub async fn round_trip(
        &mut self,
        request: &mut Vec<u8>,
        head: bool,
        max_body: usize,
        on_header: impl FnMut(&str, &str),
    ) -> Result<ConnResponse, ConnError> {
        let parsed = self.head(request, head, on_header).await?;
        let status = Some(parsed.status);
        let fail = |error| ConnError {
            error,
            stale: false,
            status,
        };
        let start = parsed.head_len;
        let mut reusable = parsed.keep_alive;

        match parsed.framing {
            ResponseFraming::None => self.body = Some((start, start)),
            ResponseFraming::Length(n) if n > max_body => {
                return Err(fail(ClientError::TooLarge));
            }
            ResponseFraming::Length(n) => {
                let end = start.saturating_add(n);
                while self.buf.len() < end {
                    if let Err(error) = fill(&self.io, &mut self.buf).await {
                        return Err(fail(ClientError::Io(error)));
                    }
                }
                // Bytes beyond the response were never asked for.
                reusable &= self.buf.len() == end;
                self.body = Some((start, end));
            }
            ResponseFraming::Chunked => {
                let mut decoder = ChunkDecoder::new();
                let mut at = start;
                loop {
                    let budget = max_body
                        .saturating_add(1)
                        .saturating_sub(self.chunked.len());
                    let input = self.buf.get(at..).unwrap_or(&[]);
                    match decoder.decode(input, &mut self.chunked, budget) {
                        Ok(used) => at += used,
                        Err(_) => return Err(fail(ClientError::InvalidResponse)),
                    }
                    if self.chunked.len() > max_body {
                        return Err(fail(ClientError::TooLarge));
                    }
                    if decoder.is_done() {
                        break;
                    }
                    // Keep the undecoded tail at the front so the buffer
                    // does not grow by the size of the whole body.
                    self.buf.drain(..at);
                    at = 0;
                    if let Err(error) = fill(&self.io, &mut self.buf).await {
                        return Err(fail(ClientError::Io(error)));
                    }
                }
                reusable &= self.buf.len() == at;
            }
            ResponseFraming::UntilClose => {
                reusable = false;
                loop {
                    if self.buf.len().saturating_sub(start) > max_body {
                        return Err(fail(ClientError::TooLarge));
                    }
                    if self.buf.capacity() - self.buf.len() < MIN_READ {
                        self.buf.reserve(MIN_READ);
                    }
                    let (result, buf) = self.io.read(std::mem::take(&mut self.buf)).await;
                    self.buf = buf;
                    match result {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(fail(ClientError::Io(error))),
                    }
                }
                self.body = Some((start, self.buf.len()));
            }
        }
        reusable &= parsed.status != StatusCode::SWITCHING_PROTOCOLS;
        self.usable = reusable;
        self.used = true;
        Ok(ConnResponse {
            status: parsed.status,
            reusable,
        })
    }

    /// Send `request`, a complete HTTP/1.1 request, and read the response
    /// as far as its body, which [`ClientConn::read_body`] then reads
    /// piece by piece. This is the way to read a body too large to hold
    /// in memory, to have it go where the caller wants it, or to put a
    /// time limit on each piece rather than on the whole.
    ///
    /// The arguments are those of [`ClientConn::round_trip`], and so is
    /// what becomes of the request buffer. The connection can carry
    /// another exchange only once the body has been read to its end, so
    /// [`ConnResponse::reusable`] is true here only for a response
    /// without one; ask [`ClientConn::is_reusable`] afterwards. To
    /// abandon a body, drop the connection.
    ///
    /// # Errors
    /// As [`ClientConn::round_trip`], but never
    /// [`ClientError::TooLarge`].
    pub async fn start(
        &mut self,
        request: &mut Vec<u8>,
        head: bool,
        on_header: impl FnMut(&str, &str),
    ) -> Result<ConnResponse, ConnError> {
        let parsed = self.head(request, head, on_header).await?;
        self.at = parsed.head_len;
        self.keep = parsed.keep_alive && parsed.status != StatusCode::SWITCHING_PROTOCOLS;
        match parsed.framing {
            ResponseFraming::None | ResponseFraming::Length(0) => self.finish(),
            ResponseFraming::Length(n) => self.rest = Rest::Length(n),
            ResponseFraming::Chunked => self.rest = Rest::Chunked(ChunkDecoder::new()),
            ResponseFraming::UntilClose => {
                self.keep = false;
                self.rest = Rest::UntilClose;
            }
        }
        Ok(ConnResponse {
            status: parsed.status,
            reusable: self.usable,
        })
    }

    /// Read some of the body that [`ClientConn::start`] left, as much as
    /// has arrived, and append it to `out`. Returns how many bytes that
    /// was; zero means that the body has ended, properly.
    ///
    /// `out` grows no further than its capacity, unless that is used up,
    /// so a caller that wants a body of a known length in one place gives
    /// a buffer of that capacity until it is full. Without TLS and
    /// chunks, the kernel writes the bytes straight into it.
    ///
    /// The buffer is lent to the socket and handed back, also on an
    /// error, when it may hold bytes beyond those counted; a future that
    /// is dropped takes it along, and leaves the connection unusable.
    ///
    /// # Errors
    /// [`ClientError::Io`] or [`ClientError::InvalidResponse`], after
    /// which the connection is unusable;
    /// [`ClientError::InvalidRequest`] if there is no body to read
    /// because no response was started or an earlier read failed.
    pub async fn read_body(&mut self, out: &mut Vec<u8>) -> Result<usize, ClientError> {
        // Lost until this read is done, in case it is dropped.
        let rest = std::mem::replace(&mut self.rest, Rest::Lost);
        match rest {
            Rest::Done => {
                self.rest = Rest::Done;
                return Ok(0);
            }
            Rest::Lost => {
                return Err(ClientError::InvalidRequest("there is no body to read"));
            }
            _ => {}
        }
        if out.capacity() == out.len() {
            out.reserve(MIN_READ);
        }
        let before = out.len();
        let room = out.capacity() - before;
        let left = match rest {
            Rest::Chunked(decoder) => return self.read_chunks(decoder, out, room).await,
            Rest::Length(left) => Some(left),
            _ => None,
        };
        let want = left.unwrap_or(usize::MAX).min(room);
        if self.at == self.buf.len() {
            self.buf.clear();
            self.at = 0;
            // A read of a few bytes costs as much as one of many, so
            // small ones are made through the buffer.
            let worth_it = want >= MIN_READ || Some(want) == left;
            let read = if worth_it && !self.io.is_tls() {
                let (read, lent) = self.io.read(std::mem::take(out)).await;
                *out = lent;
                read
            } else {
                self.buf.reserve(MIN_READ);
                let (read, lent) = self.io.read(std::mem::take(&mut self.buf)).await;
                self.buf = lent;
                read
            };
            if read.map_err(ClientError::Io)? == 0 {
                if left.is_some() {
                    return Err(ClientError::Io(io::ErrorKind::UnexpectedEof.into()));
                }
                self.finish();
                return Ok(0);
            }
        }
        let have = self.buf.get(self.at..).unwrap_or(&[]);
        let piece = have.get(..want.min(have.len())).unwrap_or(&[]);
        out.extend_from_slice(piece);
        self.at += piece.len();
        let mut n = out.len() - before;
        if n > want {
            // Bytes beyond the response were never asked for.
            out.truncate(before + want);
            n = want;
            self.keep = false;
        }
        match left {
            Some(left) if left == n => self.finish(),
            Some(left) => self.rest = Rest::Length(left - n),
            None => self.rest = Rest::UntilClose,
        }
        Ok(n)
    }

    async fn read_chunks(
        &mut self,
        mut decoder: ChunkDecoder,
        out: &mut Vec<u8>,
        room: usize,
    ) -> Result<usize, ClientError> {
        let before = out.len();
        loop {
            let input = self.buf.get(self.at..).unwrap_or(&[]);
            let used = decoder
                .decode(input, out, room)
                .map_err(|_| ClientError::InvalidResponse)?;
            self.at += used;
            if decoder.is_done() {
                self.finish();
                return Ok(out.len() - before);
            }
            if out.len() > before {
                self.rest = Rest::Chunked(decoder);
                return Ok(out.len() - before);
            }
            // Keep what was not decoded, a piece of a line, at the front.
            self.buf.drain(..self.at);
            self.at = 0;
            fill(&self.io, &mut self.buf)
                .await
                .map_err(ClientError::Io)?;
        }
    }

    /// The body was read to its end.
    fn finish(&mut self) {
        self.rest = Rest::Done;
        // Bytes beyond the response were never asked for.
        self.usable = self.keep && self.at == self.buf.len();
        self.used = true;
    }

    /// Send a request and read the response's head, which is left at the
    /// front of the buffer.
    async fn head(
        &mut self,
        request: &mut Vec<u8>,
        head: bool,
        mut on_header: impl FnMut(&str, &str),
    ) -> Result<ResponseHead, ConnError> {
        if !self.usable {
            return Err(ConnError {
                error: ClientError::InvalidRequest("the connection is no longer usable"),
                stale: false,
                status: None,
            });
        }
        // Unusable until this exchange finishes: a future dropped part way
        // leaves it so.
        self.usable = false;
        self.rest = Rest::Lost;
        self.body = None;
        self.chunked.clear();
        self.buf.clear();
        if self.buf.capacity() > KEEP {
            self.buf.shrink_to(KEEP);
        }
        if self.chunked.capacity() > KEEP {
            self.chunked.shrink_to(KEEP);
        }
        let reused = self.used;

        let fail = |error, received: bool, status: Option<StatusCode>| ConnError {
            error,
            stale: reused && !received,
            status,
        };

        let (written, returned) = self.io.write_all(std::mem::take(request)).await;
        *request = returned;
        if let Err(error) = written {
            return Err(fail(ClientError::Io(error), false, None));
        }

        // Read heads until a final one; interim (1xx) responses are skipped.
        let parsed = loop {
            match parse_response_head(&self.buf, MAX_HEAD, head, |_, _| {}) {
                Ok(Some(parsed))
                    if parsed.status.as_u16() < 200 && parsed.status.as_u16() != 101 =>
                {
                    self.buf.drain(..parsed.head_len);
                }
                Ok(Some(parsed)) => break parsed,
                Ok(None) => {
                    let received = !self.buf.is_empty();
                    if let Err(error) = fill(&self.io, &mut self.buf).await {
                        return Err(fail(ClientError::Io(error), received, None));
                    }
                }
                Err(_) => return Err(fail(ClientError::InvalidResponse, true, None)),
            }
        };
        // Once more, now that it is known to be the final head, for the
        // caller's headers. Parsing a head is cheap next to a round trip.
        if parse_response_head(&self.buf, MAX_HEAD, head, &mut on_header).is_err() {
            return Err(fail(ClientError::InvalidResponse, true, None));
        }
        Ok(parsed)
    }

    /// Close the connection, sending TLS's `close_notify` first.
    pub async fn close(self) {
        self.io.close().await;
    }
}
