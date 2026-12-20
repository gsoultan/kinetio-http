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

use kinetio_http_codec::h1::{parse_response_head, ChunkDecoder, ResponseFraming};
use kinetio_http_core::StatusCode;
use kinetio_http_tls::ClientConfig;

use crate::client::{dial, ClientError};
use crate::io::Io;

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
}

impl std::fmt::Debug for ClientConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConn")
            .field("tls", &matches!(self.io, Io::Tls(_)))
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
        let io = dial(host, port, tls, timeout).await?;
        Ok(ClientConn {
            io,
            buf: Vec::with_capacity(MIN_READ),
            chunked: Vec::new(),
            body: None,
            usable: true,
            used: false,
        })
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
        mut on_header: impl FnMut(&str, &str),
    ) -> Result<ConnResponse, ConnError> {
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
        let status = Some(parsed.status);
        if parse_response_head(&self.buf, MAX_HEAD, head, &mut on_header).is_err() {
            return Err(fail(ClientError::InvalidResponse, true, None));
        }
        let start = parsed.head_len;
        let mut reusable = parsed.keep_alive;

        match parsed.framing {
            ResponseFraming::None => self.body = Some((start, start)),
            ResponseFraming::Length(n) if n > max_body => {
                return Err(fail(ClientError::TooLarge, true, status));
            }
            ResponseFraming::Length(n) => {
                let end = start.saturating_add(n);
                while self.buf.len() < end {
                    if let Err(error) = fill(&self.io, &mut self.buf).await {
                        return Err(fail(ClientError::Io(error), true, status));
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
                        Err(_) => return Err(fail(ClientError::InvalidResponse, true, status)),
                    }
                    if self.chunked.len() > max_body {
                        return Err(fail(ClientError::TooLarge, true, status));
                    }
                    if decoder.is_done() {
                        break;
                    }
                    // Keep the undecoded tail at the front so the buffer
                    // does not grow by the size of the whole body.
                    self.buf.drain(..at);
                    at = 0;
                    if let Err(error) = fill(&self.io, &mut self.buf).await {
                        return Err(fail(ClientError::Io(error), true, status));
                    }
                }
                reusable &= self.buf.len() == at;
            }
            ResponseFraming::UntilClose => {
                reusable = false;
                loop {
                    if self.buf.len().saturating_sub(start) > max_body {
                        return Err(fail(ClientError::TooLarge, true, status));
                    }
                    if self.buf.capacity() - self.buf.len() < MIN_READ {
                        self.buf.reserve(MIN_READ);
                    }
                    let (result, buf) = self.io.read(std::mem::take(&mut self.buf)).await;
                    self.buf = buf;
                    match result {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(error) => return Err(fail(ClientError::Io(error), true, status)),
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

    /// Close the connection, sending TLS's `close_notify` first.
    pub async fn close(self) {
        self.io.close().await;
    }
}

/// Read more of the response into `buf`. The end of the connection is an
/// error here: the response is not complete.
async fn fill(io: &Io, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = std::mem::take(buf);
    if chunk.capacity() - chunk.len() < MIN_READ {
        chunk.reserve(MIN_READ);
    }
    let (result, chunk) = io.read(chunk).await;
    *buf = chunk;
    match result {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}
