//! A streamed exchange over HTTP/1.1: the request body is handed to the
//! handler as it arrives and the response is written in chunks.
//!
//! The handler, the body reader and the response writer are three futures
//! polled by the connection's one task, so nothing is spawned.

use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::io::{self, Write as _};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use kinetio::fs::File;
use kinetio::time::timeout;
use kinetio_http_codec::h1::{
    encode_chunk, encode_head, encode_last_chunk, encode_stream_head, encode_upgrade_head,
    BodyFraming, ChunkDecoder, CONTINUE,
};
use kinetio_http_core::{pool, HeaderList, Request, StatusCode};
use kinetio_http_service::stream::{exchange, FilePart, Transport};
use kinetio_http_service::Service;

use crate::conn::catch;
use crate::io::Io;
use crate::reader::Reader;

/// Request body bytes handed to the handler and not yet read by it. No
/// more are taken from the socket beyond this, which is what holds a fast
/// client back.
const WINDOW: usize = 64 * 1024;

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 8 * 1024;

/// A response body up to this size is copied next to the head, to go out
/// in one write with it.
const INLINE_BODY: usize = 16 * 1024;

/// Of a large write, the most that the client has to take in one go.
const PIECE: usize = 64 * 1024;

/// Most of a request body read and thrown away after a response that did
/// not wait for it, and how long that may take. See [`serve`].
const MAX_DISCARD: usize = 256 * 1024;
const DISCARD_TIMEOUT: Duration = Duration::from_secs(1);

/// What the response side needs to know about the request.
#[derive(Clone, Copy)]
pub(crate) struct Mode {
    /// The client understands chunked bodies (HTTP/1.1).
    pub(crate) chunked: bool,
    /// The request was HEAD: the body is never sent.
    pub(crate) head_only: bool,
    /// The connection may serve another request afterwards.
    pub(crate) keep_alive: bool,
    /// The client offers to switch protocols. If the handler does, what the
    /// client sends after its request is not HTTP, and goes to the handler
    /// as it comes until the client closes.
    pub(crate) upgrade: bool,
    /// How long the client may take none of what is sent.
    pub(crate) write_timeout: Duration,
}

/// The exchange cannot go on: the connection is lost or was misused.
struct Lost;

/// What becomes of the connection after an exchange.
pub(crate) enum After {
    /// It can serve another request; these bytes followed this one's body.
    Next(Vec<u8>),
    /// It must close, but the client may still be sending its request.
    Linger,
    /// It must close.
    Close,
}

/// Wait for the next time the task is woken, which is when the handler
/// has read or written something.
async fn woken() {
    let mut first = true;
    poll_fn(|_| {
        if std::mem::take(&mut first) {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Run one streamed exchange. `rest` holds whatever followed the request
/// head.
///
/// A handler may answer before the client has finished sending, if only
/// because the chunk that ends the body is still on its way. Closing then
/// would make the kernel reset the connection when the rest arrives, and
/// the reset can destroy the response before the client has read it. So
/// what is left of a body is read first, within limits; beyond them the
/// connection has to [linger](After::Linger).
///
/// If the client leaves before the handler has ended its response, the
/// handler is dropped. That shows while the body is read, and after it by
/// the [watch](crate::reader). It does not show while the handler leaves
/// more than [`WINDOW`] of the body unread, for then nothing is read.
pub(crate) async fn serve<S: Service>(
    input: &Reader<'_>,
    service: &S,
    request: Request<'_>,
    framing: BodyFraming,
    expect_continue: bool,
    rest: Vec<u8>,
    mode: Mode,
) -> After {
    let stream = input.stream;
    // Written before anything else can be, so that it cannot land in the
    // middle of the response.
    if expect_continue && framing != BodyFraming::None && rest.is_empty() {
        let write = stream.write_all(CONTINUE);
        match timeout(mode.write_timeout, write).await {
            Ok((Ok(()), _)) => {}
            _ => return After::Close,
        }
    }

    let (reader, writer, transport) = exchange();
    if mode.upgrade && framing == BodyFraming::None {
        transport.offer_switch();
    }
    if mode.head_only {
        transport.set_bodyless();
    }
    transport.accept_buffers();
    if stream.takes_files() {
        transport.accept_files();
    }
    let handler = pin!(service.call_stream(request, reader, writer));
    let mut handler = pin!(catch(handler));
    let raw = mode.upgrade && framing == BodyFraming::None;
    let discard = Cell::new(false);
    let mut inbound = pin!(read_body(input, &transport, &discard, framing, raw, rest));
    let mut outbound = pin!(write_response(stream, &transport, mode));
    let mut handler_done = false;
    let mut received = None;
    let mut sent = None;

    let reusable = poll_fn(|cx| {
        transport.set_waker(Some(cx.waker().clone()));
        let complete = received.is_some();
        if !handler_done {
            if let Poll::Ready(result) = handler.as_mut().poll(cx) {
                handler_done = true;
                if result.is_err() {
                    transport.abort();
                }
            }
        }
        if received.is_none() {
            if let Poll::Ready(result) = inbound.as_mut().poll(cx) {
                received = Some(result);
                if !handler_done {
                    // It first gets to answer what is now complete: a
                    // client may well have finished sending by that time.
                    cx.waker().wake_by_ref();
                }
            }
        }
        if sent.is_none() {
            if let Poll::Ready(result) = outbound.as_mut().poll(cx) {
                sent = Some(result);
            }
        }
        match (&sent, &received) {
            // Returning drops the handler, which is how it learns that
            // its client has gone.
            (Some(Err(Lost)), _) | (_, Some(Err(Lost))) => Poll::Ready(None),
            (Some(Ok(reusable)), _) if handler_done => Poll::Ready(Some(*reusable)),
            // Nothing more is read for the handler. Once it has switched
            // protocols, the end of what the client says is for it to hear.
            _ if (transport.is_offered() || complete && !raw)
                && !transport.is_ended()
                && input.client_has_gone() =>
            {
                transport.close();
                Poll::Ready(None)
            }
            _ => Poll::Pending,
        }
    })
    .await;
    let Some(reusable) = reusable else {
        return After::Close;
    };
    let received = match received {
        Some(received) => received,
        None if raw => return After::Close,
        // The client is waiting for the close to know where the response
        // ends.
        None if !reusable => return After::Linger,
        None => {
            discard.set(true);
            // Nothing is left for a reader the handler may have kept.
            transport.close();
            match timeout(DISCARD_TIMEOUT, inbound).await {
                Ok(Ok(rest)) => Ok(rest),
                _ => return After::Linger,
            }
        }
    };
    match received {
        Ok(rest) if reusable && mode.keep_alive => After::Next(rest),
        _ => After::Close,
    }
}

/// Move the request body from the socket to the handler, or nowhere once
/// `discard` is set. Returns the bytes that followed it. A `raw` request has
/// no body, but if its handler switches protocols it gets all that follows.
async fn read_body(
    reader: &Reader<'_>,
    transport: &Transport,
    discard: &Cell<bool>,
    framing: BodyFraming,
    raw: bool,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>, Lost> {
    enum Left {
        Bytes(usize),
        Chunks(ChunkDecoder),
        /// Everything, until the client closes.
        Raw,
    }
    // Until the handler switches protocols this is a request like any other,
    // without a body, and what follows it is the next one.
    while transport.is_offered() {
        if transport.is_ended() {
            return Ok(buf);
        }
        woken().await;
    }
    let mut left = match framing {
        BodyFraming::None if raw => Left::Raw,
        BodyFraming::None => Left::Bytes(0),
        BodyFraming::Length(n) => Left::Bytes(n),
        BodyFraming::Chunked => Left::Chunks(ChunkDecoder::new()),
    };
    // Delivered to the handler and not yet read by it.
    let mut unread = 0usize;
    // Thrown away so far, and where it goes on the way.
    let mut discarded = 0usize;
    let mut nowhere = Vec::new();
    // How much to read at a time: more once a read has filled the buffer.
    let mut room = MIN_READ;
    loop {
        unread = if discard.get() {
            0
        } else {
            unread.saturating_sub(transport.take_consumed())
        };
        let budget = WINDOW.saturating_sub(unread);
        let mut used = 0;
        if budget > 0 && !buf.is_empty() {
            let mut delivered = 0;
            let mut outcome = Ok(0);
            let mut fill = |into: &mut Vec<u8>| {
                let before = into.len();
                outcome = match &mut left {
                    Left::Bytes(left)
                        if into.is_empty() && buf.len() <= budget && buf.len() <= *left =>
                    {
                        // All of it is body: hand over the buffer itself.
                        // It is empty afterwards, as if it had been used.
                        std::mem::swap(into, &mut buf);
                        buf.clear();
                        *left -= into.len();
                        Ok(into.len())
                    }
                    Left::Bytes(left) => {
                        let n = (*left).min(buf.len()).min(budget);
                        into.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                        *left -= n;
                        Ok(n)
                    }
                    Left::Chunks(decoder) => decoder.decode(&buf, into, budget),
                    Left::Raw => {
                        let n = buf.len().min(budget);
                        into.extend_from_slice(buf.get(..n).unwrap_or(&[]));
                        Ok(n)
                    }
                };
                delivered = into.len() - before;
            };
            if discard.get() {
                nowhere.clear();
                fill(&mut nowhere);
            } else {
                transport.deliver(fill);
            }
            let Ok(n) = outcome else {
                transport.close();
                return Err(Lost);
            };
            used = n;
            buf.drain(..used.min(buf.len()));
            unread += delivered;
        }
        let done = match &left {
            Left::Bytes(left) => *left == 0,
            Left::Chunks(decoder) => decoder.is_done(),
            Left::Raw => false,
        };
        if done {
            transport.end();
            return Ok(buf);
        }
        if discard.get() {
            discarded = discarded.saturating_add(used);
            let hopeless = matches!(left, Left::Bytes(left) if left > MAX_DISCARD);
            if discarded > MAX_DISCARD || hopeless {
                return Err(Lost);
            }
        }
        if used > 0 {
            continue;
        }
        if budget == 0 {
            woken().await;
            continue;
        }
        // Everything in `buf` has been used, or is the start of a line
        // whose rest is still to come.
        let wanted = room.saturating_sub(buf.len()).max(MIN_READ);
        if buf.capacity() - buf.len() < wanted {
            buf.reserve_exact(wanted);
        }
        let (result, back) = reader.read(buf).await;
        buf = back;
        if buf.len() == buf.capacity() {
            room = WINDOW;
        }
        if matches!((&left, &result), (Left::Raw, Ok(0))) {
            // The client has said all it will; the handler may still
            // have things to send.
            transport.end();
            return Ok(buf);
        }
        if !matches!(result, Ok(n) if n > 0) {
            transport.close();
            return Err(Lost);
        }
    }
}

/// Move the response from the handler to the socket. Returns whether the
/// response ended in a way that leaves the connection usable.
async fn write_response(stream: &Io, transport: &Transport, mode: Mode) -> Result<bool, Lost> {
    let mut out = pool::take();
    let result = write_response_through(&mut out, stream, transport, mode).await;
    pool::give(out);
    result
}

async fn write_response_through(
    out: &mut Vec<u8>,
    stream: &Io,
    transport: &Transport,
    mode: Mode,
) -> Result<bool, Lost> {
    let mut head_sent = false;
    // Whether body bytes go on the wire, and whether as chunks.
    let (mut body, mut chunked) = (false, false);
    // Whether the client can tell where the response ends.
    let mut delimited = true;
    loop {
        out.clear();
        pool::trim(out);
        let mut finished = false;
        if transport.is_aborted() {
            // The handler panicked. A response that has started cannot be
            // taken back; cutting it short tells the client it is broken.
            if !head_sent {
                encode_head(
                    out,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &HeaderList::new(),
                    0,
                    false,
                    &crate::date::now(),
                );
                let _ = write(stream, out, mode).await;
            }
            transport.close();
            return Err(Lost);
        }
        if !head_sent {
            if let Some(head) = transport.take_head() {
                head_sent = true;
                let date = crate::date::now();
                if head.status == StatusCode::SWITCHING_PROTOCOLS {
                    // From here on the bytes are the new protocol's,
                    // until one side closes.
                    encode_upgrade_head(out, &head.headers, &date);
                    (body, chunked, delimited) = (true, false, false);
                    finished = head.end;
                } else if head.end {
                    encode_head(out, head.status, &head.headers, 0, mode.keep_alive, &date);
                    finished = true;
                } else if let Some(length) = transport
                    .announced_length()
                    .and_then(|n| usize::try_from(n).ok())
                    .or_else(|| transport.complete_length())
                    .filter(|_| !head.status.is_bodyless())
                {
                    // The handler said how long the body is, or all of it
                    // is already here: a length rather than chunks.
                    encode_head(
                        out,
                        head.status,
                        &head.headers,
                        length,
                        mode.keep_alive,
                        &date,
                    );
                    (body, chunked, delimited) = (!mode.head_only, false, true);
                } else {
                    body = !mode.head_only && !head.status.is_bodyless();
                    // A response without a body needs no framing of its
                    // own to be followed by another.
                    chunked = mode.chunked || !body;
                    delimited = chunked;
                    encode_stream_head(
                        out,
                        head.status,
                        &head.headers,
                        chunked,
                        mode.keep_alive,
                        &date,
                    );
                }
            }
        }
        if head_sent && !finished {
            let mut held = false;
            transport.outbound(|data| {
                if body && chunked {
                    encode_chunk(out, data);
                } else if body && out.is_empty() {
                    // Send the handler's buffer itself.
                    std::mem::swap(out, data);
                } else if body && data.len() > INLINE_BODY {
                    // Likewise, once the head is out of the way.
                    held = true;
                    return;
                } else if body {
                    out.extend_from_slice(data);
                }
                data.clear();
            });
            if held {
                if !write(stream, out, mode).await {
                    transport.close();
                    return Err(Lost);
                }
                continue;
            }
            if let Some(trailers) = transport.take_finish() {
                if body && chunked {
                    encode_last_chunk(out, trailers.as_ref());
                }
                finished = true;
            }
        }
        if out.is_empty() && !finished {
            if let Some(part) = transport.take_file() {
                if body {
                    if !send_file(stream, transport, part, mode).await {
                        transport.close();
                        return Err(Lost);
                    }
                } else {
                    transport.file_sent(Ok(()), 0);
                }
                continue;
            }
            if let Some(mut lent) = transport.take_lent() {
                if body && !write_lent(stream, out, &mut lent, chunked, mode).await {
                    transport.close();
                    return Err(Lost);
                }
                transport.give_back(lent);
                continue;
            }
            woken().await;
            continue;
        }
        if !out.is_empty() && !write(stream, out, mode).await {
            transport.close();
            return Err(Lost);
        }
        if finished {
            return Ok(delimited);
        }
    }
}

/// Write `out`. The client may take as long as it needs, provided it keeps
/// taking some.
async fn write(stream: &Io, out: &mut Vec<u8>, mode: Mode) -> bool {
    let limit = mode.write_timeout;
    let buf = std::mem::take(out);
    if buf.len() <= PIECE {
        let Ok((result, buf)) = timeout(limit, stream.write_all(buf)).await else {
            return false;
        };
        *out = buf;
        return result.is_ok();
    }
    #[cfg(feature = "tls")]
    if let Io::Tls(tls) = stream {
        for piece in buf.chunks(PIECE) {
            if !matches!(timeout(limit, tls.write_all(piece)).await, Ok(Ok(()))) {
                return false;
            }
        }
        *out = buf;
        return true;
    }
    // One write takes as much as the socket has room for. Only what is left
    // after it is copied, a piece at a time.
    let Ok((Ok(sent), buf)) = timeout(limit, stream.write(buf)).await else {
        return false;
    };
    let mut piece = pool::take();
    for part in buf.get(sent..).unwrap_or(&[]).chunks(PIECE) {
        piece.clear();
        piece.extend_from_slice(part);
        match timeout(limit, stream.write_all(piece)).await {
            Ok((Ok(()), back)) => piece = back,
            _ => return false,
        }
    }
    pool::give(piece);
    *out = buf;
    true
}

/// Write a buffer that the handler lent. `out` is empty, before and after.
async fn write_lent(
    stream: &Io,
    out: &mut Vec<u8>,
    lent: &mut Vec<u8>,
    chunked: bool,
    mode: Mode,
) -> bool {
    if chunked {
        // Writing to a `Vec` cannot fail.
        let _ = write!(out, "{:x}\r\n", lent.len());
        if !write(stream, out, mode).await {
            return false;
        }
        out.clear();
        out.extend_from_slice(b"\r\n");
    }
    let sent = write(stream, lent, mode).await && (!chunked || write(stream, out, mode).await);
    out.clear();
    sent
}

/// Send part of a file and tell the handler how that went. False if the
/// client will not take it in time.
async fn send_file(stream: &Io, transport: &Transport, part: FilePart, mode: Mode) -> bool {
    let (mut file, mut pos, mut len) = (File::from(part.file), part.pos, part.len);
    while len > 0 {
        let sending = stream.send_file(file, pos, len);
        let (result, back) = match timeout(mode.write_timeout, sending).await {
            Ok(done) => done,
            Err(_) => return false,
        };
        file = back;
        match result.map(|sent| sent.min(len)) {
            Ok(0) => {
                transport.file_sent(Err(io::ErrorKind::UnexpectedEof.into()), len);
                return true;
            }
            Ok(sent) => {
                pos += sent;
                len -= sent;
            }
            Err(error) => {
                transport.file_sent(Err(error), len);
                return true;
            }
        }
    }
    transport.file_sent(Ok(()), 0);
    true
}
