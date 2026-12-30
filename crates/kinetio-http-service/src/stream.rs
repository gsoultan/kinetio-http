//! Streamed exchanges: a request body read as it arrives and a response
//! written in pieces, optionally ending in trailers.
//!
//! [`exchange`] makes the three ends of one exchange. The handler gets the
//! [`BodyReader`] and [`ResponseWriter`]; the connection driver keeps the
//! [`Transport`] and moves bytes between it and the wire. Both directions
//! apply backpressure: the peer may only send what the handler has read,
//! and [`ResponseWriter::write`] waits while too much is queued. The memory
//! that a large message took is given back once it has been passed on.

use std::cell::RefCell;
use std::fs::File;
use std::future::poll_fn;
use std::io;
use std::rc::Rc;
use std::task::{Poll, Waker};

use kinetio_http_core::{pool, HeaderList, StatusCode};

/// [`ResponseWriter::write`] waits while more than this is queued.
const HIGH_WATER: usize = 64 * 1024;

/// The exchange ended before it was complete: the peer reset the stream
/// or the connection was lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reset;

impl std::fmt::Display for Reset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stream reset")
    }
}

impl std::error::Error for Reset {}

impl From<Reset> for io::Error {
    fn from(_: Reset) -> io::Error {
        io::ErrorKind::ConnectionReset.into()
    }
}

/// Part of a file, to be sent as part of a body.
#[derive(Debug)]
pub struct FilePart {
    /// The file.
    pub file: File,
    /// Where the part starts.
    pub pos: u64,
    /// How long it is.
    pub len: u64,
}

/// The head of a streamed response.
#[derive(Debug)]
pub struct Head {
    /// The status code.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderList,
    /// Whether the head is the whole response.
    pub end: bool,
}

#[derive(Default)]
struct State {
    inbound: Vec<u8>,
    in_end: bool,
    /// There is no body, but an offer to go on with another protocol, which
    /// the handler has not taken up.
    offered: bool,
    consumed: usize,
    reader: Option<Waker>,

    head: Option<Head>,
    head_set: bool,
    /// Headers to add to the head when it is set.
    extra: Option<HeaderList>,
    outbound: Vec<u8>,
    /// Whether the transport sends files itself.
    takes_files: bool,
    /// Goes out after `outbound`. Nothing is queued behind it: the handler
    /// waits for `file_result`.
    file: Option<FilePart>,
    file_result: Option<io::Result<()>>,
    /// Whether the transport sends lent buffers and hands them back.
    takes_buffers: bool,
    /// Goes out after `outbound`, like a file: the handler waits for
    /// `returned`.
    lent: Option<Vec<u8>>,
    returned: Option<Vec<u8>>,
    /// How the response ends, once the handler has said so.
    finish: Option<Option<HeaderList>>,
    done: bool,
    aborted: bool,
    writer: Option<Waker>,
    /// The length of the body, if the handler said it, and how much of it
    /// is still to be written.
    length: Option<u64>,
    left: u64,
    /// The client gets no body (a `HEAD` request), so none is missed.
    bodyless: bool,

    closed: bool,
    transport: Option<Waker>,
}

impl State {
    fn notify_transport(&self) {
        if let Some(waker) = &self.transport {
            waker.wake_by_ref();
        }
    }

    /// Whether `n` more bytes can be written. More than the length that
    /// was announced would be taken for the next response, so then the
    /// exchange fails.
    fn admit(&mut self, n: u64) -> Result<(), Reset> {
        if self.closed || self.aborted {
            return Err(Reset);
        }
        if self.length.is_some() {
            match self.left.checked_sub(n) {
                Some(left) => self.left = left,
                None => {
                    self.fail();
                    return Err(Reset);
                }
            }
        }
        Ok(())
    }

    /// The handler ended the response. One shorter than announced must
    /// not look complete.
    fn end(&mut self, trailers: Option<HeaderList>) {
        self.done = true;
        if self.length.is_some() && self.left > 0 && !self.bodyless {
            self.fail();
        } else {
            self.finish = Some(trailers);
            self.notify_transport();
        }
    }

    fn fail(&mut self) {
        self.aborted = true;
        self.outbound.clear();
        pool::trim(&mut self.outbound);
        self.notify_transport();
    }
}

/// Exchange states kept per thread for reuse.
const KEEP_STATES: usize = 1024;

thread_local! {
    /// States whose exchanges have ended, so that a new exchange does not
    /// allocate one. Each is held only here.
    static STATES: RefCell<Vec<Rc<RefCell<State>>>> = const { RefCell::new(Vec::new()) };
}

/// A fresh state: a reused one if there is one.
fn new_state() -> Rc<RefCell<State>> {
    STATES
        .try_with(|states| states.try_borrow_mut().ok()?.pop())
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Called as each end of an exchange is dropped: the last one keeps the
/// state for the next exchange. The caller's own reference goes away
/// after this, leaving the pool's the only one.
fn recycle(state: &Rc<RefCell<State>>) {
    if Rc::strong_count(state) != 1 || Rc::weak_count(state) != 0 {
        return;
    }
    let Ok(mut guard) = state.try_borrow_mut() else {
        return;
    };
    // Drops wakers, heads and trailers now, but keeps the body buffers'
    // memory when it is modest.
    let inner = &mut *guard;
    let mut fresh = State::default();
    for (old, new) in [
        (&mut inner.inbound, &mut fresh.inbound),
        (&mut inner.outbound, &mut fresh.outbound),
    ] {
        if old.capacity() <= HIGH_WATER {
            old.clear();
            std::mem::swap(old, new);
        }
    }
    *inner = fresh;
    drop(guard);
    let _ = STATES.try_with(|states| {
        if let Ok(mut states) = states.try_borrow_mut() {
            if states.len() < KEEP_STATES {
                states.push(state.clone());
            }
        }
    });
}

/// Make the three ends of a streamed exchange.
#[must_use]
pub fn exchange() -> (BodyReader, ResponseWriter, Transport) {
    let state = new_state();
    (
        BodyReader {
            state: state.clone(),
        },
        ResponseWriter {
            state: state.clone(),
        },
        Transport { state },
    )
}

/// The request body of a streamed exchange.
pub struct BodyReader {
    state: Rc<RefCell<State>>,
}

impl std::fmt::Debug for BodyReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyReader").finish_non_exhaustive()
    }
}

impl BodyReader {
    /// Wait for body bytes and append everything that has arrived to
    /// `into`. Returns how many bytes were added; zero means the body is
    /// complete.
    ///
    /// A request without a body may offer to switch protocols (HTTP/1.1's
    /// `Upgrade`). Once the handler has taken that up, by sending
    /// `101 Switching Protocols`, this reads what the client says in the new
    /// protocol, until it closes; until then it returns zero.
    ///
    /// # Errors
    /// [`Reset`] if the stream ended before the body did.
    pub async fn read(&mut self, into: &mut Vec<u8>) -> Result<usize, Reset> {
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if !state.inbound.is_empty() {
                let n = state.inbound.len();
                if into.is_empty() && into.capacity() <= state.inbound.capacity() {
                    // Hand over the whole buffer instead of copying it.
                    std::mem::swap(into, &mut state.inbound);
                } else {
                    into.append(&mut state.inbound);
                }
                pool::trim(&mut state.inbound);
                state.consumed += n;
                state.notify_transport();
                return Poll::Ready(Ok(n));
            }
            if state.in_end || state.offered {
                return Poll::Ready(Ok(0));
            }
            if state.closed {
                return Poll::Ready(Err(Reset));
            }
            state.reader = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// The response of a streamed exchange.
///
/// Dropping the writer ends the response: cleanly if it was started and is
/// as long as [announced](Self::send_sized_head), with
/// `500 Internal Server Error` if it was not started.
pub struct ResponseWriter {
    state: Rc<RefCell<State>>,
}

impl std::fmt::Debug for ResponseWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseWriter").finish_non_exhaustive()
    }
}

impl ResponseWriter {
    /// Start the response. Only the first call has an effect; without one,
    /// the first [`ResponseWriter::write`] starts a plain `200 OK`.
    pub fn send_head(&mut self, status: StatusCode, headers: HeaderList) {
        self.set_head(status, headers, false);
    }

    /// Start a response whose body is `length` bytes long, and say so to
    /// the client: over HTTP/1.1 with a `content-length`, so that the body
    /// needs no chunks and goes out as it is. This is the way to send a
    /// file, or a part of one. Like [`ResponseWriter::send_head`], it has
    /// an effect only as the first call.
    ///
    /// The handler has to keep its word. Writing more fails, and a
    /// response that is finished or dropped before all of it was written
    /// is cut off, as by [`ResponseWriter::abort`]. The answer to a `HEAD`
    /// request may stay without the body.
    pub fn send_sized_head(&mut self, status: StatusCode, headers: HeaderList, length: u64) {
        {
            let mut state = self.state.borrow_mut();
            if state.head_set {
                return;
            }
            state.length = Some(length);
            state.left = length;
        }
        self.set_head(status, headers, false);
    }

    /// Give up on a response that has gone wrong part way: the connection
    /// or stream is broken off, which tells the client that what it has is
    /// not all of it. If nothing was sent yet it gets a
    /// `500 Internal Server Error` instead.
    pub fn abort(self) {
        let mut state = self.state.borrow_mut();
        if !state.done {
            state.done = true;
            state.fail();
        }
    }

    /// Add `headers` to the response's head, after the ones the handler
    /// sends: a wrapper's way to add its own headers to a response a
    /// service it wraps writes. Headers added once the head has gone out
    /// are dropped.
    pub fn add_headers(&mut self, headers: HeaderList) {
        let mut state = self.state.borrow_mut();
        if state.head_set {
            return;
        }
        match &mut state.extra {
            Some(extra) => extra.append(headers),
            None => state.extra = Some(headers),
        }
    }

    fn set_head(&mut self, status: StatusCode, mut headers: HeaderList, end: bool) {
        let mut state = self.state.borrow_mut();
        if !state.head_set {
            if let Some(extra) = state.extra.take() {
                headers.append(extra);
            }
            state.head_set = true;
            state.offered &= status != StatusCode::SWITCHING_PROTOCOLS;
            state.head = Some(Head {
                status,
                headers,
                end,
            });
            state.notify_transport();
        }
    }

    /// Send a response that is nothing but a head, and finish.
    pub fn respond(mut self, status: StatusCode, headers: HeaderList) {
        self.set_head(status, headers, true);
        self.state.borrow_mut().done = true;
    }

    /// Queue `data`, then wait until the transport has caught up enough
    /// to take more.
    ///
    /// # Errors
    /// [`Reset`] if the stream is gone; the handler should stop.
    pub async fn write(&mut self, data: &[u8]) -> Result<(), Reset> {
        self.set_head(StatusCode::OK, HeaderList::new(), false);
        {
            let mut state = self.state.borrow_mut();
            state.admit(data.len() as u64)?;
            state.outbound.extend_from_slice(data);
            state.notify_transport();
        }
        self.wait_drained().await
    }

    /// Like [`write`](Self::write), but takes the bytes out of `data`,
    /// leaving it empty. When nothing is queued the buffer itself is
    /// handed over, so the bytes are not copied, and `data` becomes one
    /// that was sent before, unless that was a large one, which is not
    /// kept. If they do not fit behind what is queued,
    /// this waits for that to be taken first, so that the queue does not
    /// grow.
    ///
    /// # Errors
    /// [`Reset`] if the stream is gone; the handler should stop.
    pub async fn write_vec(&mut self, data: &mut Vec<u8>) -> Result<(), Reset> {
        self.set_head(StatusCode::OK, HeaderList::new(), false);
        self.state.borrow_mut().admit(data.len() as u64)?;
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if state.closed {
                return Poll::Ready(Err(Reset));
            }
            if state.outbound.is_empty() {
                std::mem::swap(&mut state.outbound, data);
            } else if state.outbound.len() + data.len() <= HIGH_WATER {
                state.outbound.append(data);
            } else {
                state.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            pool::trim(data);
            state.notify_transport();
            Poll::Ready(Ok(()))
        })
        .await?;
        self.wait_drained().await
    }

    /// Write `data` and wait until all of it has been sent. The buffer then
    /// comes back with its contents, so a handler that keeps large buffers
    /// can use them again: [`write_vec`](Self::write_vec) gives them away.
    /// HTTP/1.1 sends the bytes from the buffer itself; elsewhere they are
    /// copied.
    ///
    /// A handler that is dropped while it waits, or gets an error, may lose
    /// the buffer.
    ///
    /// # Errors
    /// [`Reset`] if the stream is gone; the handler should stop.
    pub async fn lend(&mut self, data: &mut Vec<u8>) -> Result<(), Reset> {
        if data.is_empty() || !self.state.borrow().takes_buffers {
            return self.write(data).await;
        }
        self.set_head(StatusCode::OK, HeaderList::new(), false);
        {
            let mut state = self.state.borrow_mut();
            state.admit(data.len() as u64)?;
            state.returned = None;
            state.lent = Some(std::mem::take(data));
            state.notify_transport();
        }
        *data = poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if let Some(data) = state.returned.take() {
                return Poll::Ready(Ok(data));
            }
            if state.closed {
                return Poll::Ready(Err(Reset));
            }
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        })
        .await?;
        Ok(())
    }

    /// Whether [`ResponseWriter::send_file`] works: the transport can send
    /// files, and this response has an announced length.
    #[must_use]
    pub fn sends_files(&self) -> bool {
        let state = self.state.borrow();
        state.takes_files && state.length.is_some()
    }

    /// Have the transport send `len` bytes of `file` from `pos`, then close
    /// it. Not every transport can: `kinetio_http::stream::write_file` does
    /// the same with any, and is the one to use.
    ///
    /// # Errors
    /// As for `write_file`, and [`Unsupported`](io::ErrorKind::Unsupported)
    /// unless [`ResponseWriter::sends_files`].
    pub async fn send_file(&mut self, file: File, pos: u64, len: u64) -> io::Result<()> {
        if !self.sends_files() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        {
            let mut state = self.state.borrow_mut();
            state.admit(len)?;
            state.file_result = None;
            state.file = Some(FilePart { file, pos, len });
            state.notify_transport();
        }
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if let Some(result) = state.file_result.take() {
                return Poll::Ready(result);
            }
            if state.closed {
                return Poll::Ready(Err(Reset.into()));
            }
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Wait until the transport has caught up enough to take more.
    async fn wait_drained(&mut self) -> Result<(), Reset> {
        poll_fn(|cx| {
            let mut state = self.state.borrow_mut();
            if state.closed {
                return Poll::Ready(Err(Reset));
            }
            if state.outbound.len() <= HIGH_WATER {
                return Poll::Ready(Ok(()));
            }
            state.writer = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// End the response, with `trailers` if given, after everything
    /// written so far.
    pub fn finish(mut self, trailers: Option<HeaderList>) {
        self.set_head(StatusCode::OK, HeaderList::new(), false);
        self.state.borrow_mut().end(trailers);
    }
}

impl Drop for ResponseWriter {
    fn drop(&mut self) {
        self.end();
        recycle(&self.state);
    }
}

impl Drop for BodyReader {
    fn drop(&mut self) {
        recycle(&self.state);
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        recycle(&self.state);
    }
}

impl ResponseWriter {
    /// End the response if the handler did not: with an error status if
    /// it sent nothing, otherwise with no trailers.
    fn end(&mut self) {
        let Ok(mut state) = self.state.try_borrow_mut() else {
            return;
        };
        if state.done {
            return;
        }
        if state.head_set {
            state.end(None);
        } else {
            state.done = true;
            state.head_set = true;
            state.head = Some(Head {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                headers: HeaderList::new(),
                end: true,
            });
        }
        state.notify_transport();
    }
}

/// The connection driver's end of a streamed exchange. Handlers never see
/// this; it is public for transports built outside this crate. Clones
/// share the exchange.
#[derive(Clone)]
pub struct Transport {
    state: Rc<RefCell<State>>,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport").finish_non_exhaustive()
    }
}

impl Transport {
    /// Set the waker to call when the handler has read or written.
    pub fn set_waker(&self, waker: Option<Waker>) {
        self.state.borrow_mut().transport = waker;
    }

    /// Hand request body bytes to the reader: `fill` appends them to the
    /// buffer it is given.
    pub fn deliver(&self, fill: impl FnOnce(&mut Vec<u8>)) {
        let mut state = self.state.borrow_mut();
        fill(&mut state.inbound);
        if let Some(waker) = state.reader.take() {
            waker.wake();
        }
    }

    /// The request body is complete.
    pub fn end(&self) {
        let mut state = self.state.borrow_mut();
        state.in_end = true;
        if let Some(waker) = state.reader.take() {
            waker.wake();
        }
    }

    /// The request has no body, but its client offers to go on in another
    /// protocol. Until the handler takes that up, with `101 Switching
    /// Protocols`, the reader finds the end of the body, and what the client
    /// sends must not be [delivered](Self::deliver): it may be its next
    /// request. To be called before the handler can answer.
    pub fn offer_switch(&self) {
        self.state.borrow_mut().offered = true;
    }

    /// Whether there is an [offer](Self::offer_switch) that the handler has
    /// not taken up.
    #[must_use]
    pub fn is_offered(&self) -> bool {
        self.state.borrow().offered
    }

    /// The stream is gone: pending and future reads and writes fail.
    pub fn close(&self) {
        let mut state = self.state.borrow_mut();
        state.closed = true;
        state.outbound.clear();
        pool::trim(&mut state.outbound);
        state.file = None;
        state.lent = None;
        for waker in [state.reader.take(), state.writer.take()]
            .into_iter()
            .flatten()
        {
            waker.wake();
        }
    }

    /// Say that this transport sends files itself, if the response has an
    /// announced length: it then has to look for them with
    /// [`Transport::take_file`].
    pub fn accept_files(&self) {
        self.state.borrow_mut().takes_files = true;
    }

    /// The part of a file to send next, once everything written before it
    /// has been taken. The handler waits for [`Transport::file_sent`].
    #[must_use]
    pub fn take_file(&self) -> Option<FilePart> {
        let mut state = self.state.borrow_mut();
        if state.outbound.is_empty() {
            state.file.take()
        } else {
            None
        }
    }

    /// The part from [`Transport::take_file`] has been sent, or all but
    /// `missing` bytes of it.
    pub fn file_sent(&self, result: io::Result<()>, missing: u64) {
        let mut state = self.state.borrow_mut();
        // The response is then shorter than announced, unless the handler
        // makes up for it.
        state.left += missing;
        state.file_result = Some(result);
        if let Some(waker) = state.writer.take() {
            waker.wake();
        }
    }

    /// Say that this transport sends the buffers of
    /// [`ResponseWriter::lend`] itself; see [`Transport::take_lent`].
    pub fn accept_buffers(&self) {
        self.state.borrow_mut().takes_buffers = true;
    }

    /// The lent buffer to send next, once everything written before it has
    /// been taken. The handler waits for [`Transport::give_back`].
    #[must_use]
    pub fn take_lent(&self) -> Option<Vec<u8>> {
        let mut state = self.state.borrow_mut();
        if state.outbound.is_empty() {
            state.lent.take()
        } else {
            None
        }
    }

    /// The buffer from [`Transport::take_lent`] has been sent.
    pub fn give_back(&self, data: Vec<u8>) {
        let mut state = self.state.borrow_mut();
        state.returned = Some(data);
        if let Some(waker) = state.writer.take() {
            waker.wake();
        }
    }

    /// Mark the exchange as failed (the handler panicked): the transport
    /// should reset the stream rather than end it cleanly.
    pub fn abort(&self) {
        let mut state = self.state.borrow_mut();
        state.aborted = true;
        state.notify_transport();
    }

    /// Whether [`Transport::abort`] was called.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        self.state.borrow().aborted
    }

    /// Say that the client gets no body whatever the handler writes, as
    /// in the answer to a `HEAD` request.
    pub fn set_bodyless(&self) {
        self.state.borrow_mut().bodyless = true;
    }

    /// The length the handler announced for the response's body. If it
    /// does not keep to it, the exchange [is aborted](Self::is_aborted).
    #[must_use]
    pub fn announced_length(&self) -> Option<u64> {
        self.state.borrow().length
    }

    /// Bytes the handler has read since the last call, to be returned to
    /// the peer's flow-control window.
    #[must_use]
    pub fn take_consumed(&self) -> usize {
        std::mem::take(&mut self.state.borrow_mut().consumed)
    }

    /// The response head, once, when the handler has set it.
    #[must_use]
    pub fn take_head(&self) -> Option<Head> {
        self.state.borrow_mut().head.take()
    }

    /// Let the transport take response body bytes: `drain` removes what
    /// it takes from the buffer it is given.
    pub fn outbound(&self, drain: impl FnOnce(&mut Vec<u8>)) {
        let mut state = self.state.borrow_mut();
        drain(&mut state.outbound);
        pool::trim(&mut state.outbound);
        if state.outbound.len() <= HIGH_WATER {
            if let Some(waker) = state.writer.take() {
                waker.wake();
            }
        }
    }

    /// How the response ends, once the handler has finished it and every
    /// body byte has been taken: `Some(trailers)`, returned once.
    #[must_use]
    pub fn take_finish(&self) -> Option<Option<HeaderList>> {
        let mut state = self.state.borrow_mut();
        if state.outbound.is_empty() && state.lent.is_none() && state.file.is_none() {
            state.finish.take()
        } else {
            None
        }
    }

    /// When the handler has already written the whole response and ends
    /// it without trailers: the length of the body. A transport can then
    /// send it with a `content-length` instead of chunks.
    #[must_use]
    pub fn complete_length(&self) -> Option<usize> {
        let state = self.state.borrow();
        matches!(state.finish, Some(None)).then_some(state.outbound.len())
    }

    /// Whether the handler has ended the response, of which some may still
    /// be waiting here. Until then a client that leaves makes the handler's
    /// work pointless; from then on it does not matter to the handler.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.state.borrow().done
    }

    /// Whether the handler is done with the response and the transport
    /// has taken all of it.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        let state = self.state.borrow();
        state.closed
            || (state.done
                && state.head.is_none()
                && state.outbound.is_empty()
                && state.finish.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Wake};

    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counter() -> (Arc<Counter>, Waker) {
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        (counter.clone(), Waker::from(counter))
    }

    #[test]
    fn reading() {
        let (mut reader, _writer, transport) = exchange();
        let (wakes, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        let mut body = Vec::new();
        {
            let mut read = pin!(reader.read(&mut body));
            assert!(read.as_mut().poll(&mut cx).is_pending());
            transport.deliver(|buf| buf.extend_from_slice(b"abc"));
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
            assert_eq!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(3)));
        }
        assert_eq!(body, b"abc");
        assert_eq!(transport.take_consumed(), 3);
        assert_eq!(transport.take_consumed(), 0);
        transport.deliver(|buf| buf.extend_from_slice(b"de"));
        transport.end();
        assert_eq!(
            pin!(reader.read(&mut body)).poll(&mut cx),
            Poll::Ready(Ok(2))
        );
        assert_eq!(
            pin!(reader.read(&mut body)).poll(&mut cx),
            Poll::Ready(Ok(0))
        );
        assert_eq!(body, b"abcde");

        let (mut reader, _writer, transport) = exchange();
        transport.close();
        assert_eq!(
            pin!(reader.read(&mut body)).poll(&mut cx),
            Poll::Ready(Err(Reset))
        );
    }

    /// A request without a body does not wait for one because its client
    /// would rather speak another protocol.
    #[test]
    fn an_offer_is_no_body_until_it_is_taken_up() {
        let (_wakes, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        for status in [StatusCode::SWITCHING_PROTOCOLS, StatusCode::OK] {
            let (mut reader, mut writer, transport) = exchange();
            transport.offer_switch();
            let mut body = Vec::new();
            assert_eq!(
                pin!(reader.read(&mut body)).poll(&mut cx),
                Poll::Ready(Ok(0))
            );
            writer.send_head(status, HeaderList::new());
            let taken = status == StatusCode::SWITCHING_PROTOCOLS;
            assert_eq!(transport.is_offered(), !taken);
            assert_eq!(
                pin!(reader.read(&mut body)).poll(&mut cx),
                if taken {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(0))
                }
            );
        }
        // The next exchange gets the state of the last one, but no offer.
        assert!(!exchange().2.is_offered());
    }

    #[test]
    fn added_headers_follow_the_handlers() {
        let (_reader, mut writer, transport) = exchange();
        let mut ours = HeaderList::new();
        ours.insert("x-frame-options", "DENY").unwrap();
        writer.add_headers(ours);
        let mut more = HeaderList::new();
        more.insert("x-content-type-options", "nosniff").unwrap();
        writer.add_headers(more);
        let mut theirs = HeaderList::new();
        theirs.insert("content-type", "application/grpc").unwrap();
        writer.send_head(StatusCode::OK, theirs);
        let late = HeaderList::new();
        writer.add_headers(late);
        let head = transport.take_head().unwrap();
        let names: Vec<&str> = head.headers.iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            ["content-type", "x-frame-options", "x-content-type-options"]
        );

        // A plain respond gets them too, and a recycled state starts clean.
        drop((_reader, writer, transport));
        let (_reader, mut writer, transport) = exchange();
        let mut ours = HeaderList::new();
        ours.insert("x-frame-options", "DENY").unwrap();
        writer.add_headers(ours);
        writer.respond(StatusCode::FORBIDDEN, HeaderList::new());
        let head = transport.take_head().unwrap();
        assert_eq!(head.headers.get("x-frame-options"), Some("DENY"));
        let (_reader, writer, transport) = exchange();
        writer.respond(StatusCode::OK, HeaderList::new());
        assert!(transport.take_head().unwrap().headers.is_empty());
    }

    #[test]
    fn writing_with_backpressure() {
        let (_reader, mut writer, transport) = exchange();
        let (wakes, waker) = counter();
        transport.set_waker(Some(waker.clone()));
        let mut cx = Context::from_waker(&waker);
        assert_eq!(
            pin!(writer.write(b"hello")).poll(&mut cx),
            Poll::Ready(Ok(()))
        );
        assert!(wakes.0.load(Ordering::Relaxed) >= 1);
        let head = transport.take_head().unwrap();
        assert_eq!((head.status, head.end), (StatusCode::OK, false));
        assert!(transport.take_head().is_none());

        let big = vec![0u8; HIGH_WATER + 1];
        {
            let mut write = pin!(writer.write(&big));
            assert!(write.as_mut().poll(&mut cx).is_pending());
            assert!(transport.take_finish().is_none());
            let mut taken = Vec::new();
            transport.outbound(|buf| taken.append(buf));
            assert_eq!(taken.len(), 5 + big.len());
            assert_eq!(write.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        }
        assert!(!transport.is_drained());
        let mut trailers = HeaderList::new();
        trailers.insert("grpc-status", "0").unwrap();
        writer.finish(Some(trailers));
        let finish = transport.take_finish().unwrap().unwrap();
        assert_eq!(finish.get("grpc-status"), Some("0"));
        assert!(transport.is_drained());
    }

    /// However a large message goes through an exchange, its memory goes
    /// with it.
    #[test]
    fn a_large_message_leaves_no_room_behind() {
        const LARGE: usize = 8 << 20;
        const LITTLE: usize = 1 << 20;
        let (_, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        let (mut reader, mut writer, transport) = exchange();
        let held = || {
            let state = transport.state.borrow();
            state.inbound.capacity().max(state.outbound.capacity())
        };

        // Handed over, for a buffer that was large before, and copied behind
        // what the reader has already.
        for mut body in [Vec::with_capacity(LARGE), vec![0]] {
            transport.deliver(|buf| buf.resize(LARGE, 1));
            let read = pin!(reader.read(&mut body)).poll(&mut cx);
            assert_eq!(read, Poll::Ready(Ok(LARGE)));
            assert!(held() <= LITTLE, "{}", held());
        }

        // Taken out of the queue, or swapped for a buffer that was large
        // before.
        let mut data = vec![2; LARGE];
        for taken in [vec![0], Vec::with_capacity(LARGE)] {
            let mut write = pin!(writer.write(&data));
            assert!(write.as_mut().poll(&mut cx).is_pending());
            let mut taken = taken;
            transport.outbound(|buf| {
                if taken.is_empty() {
                    std::mem::swap(buf, &mut taken);
                } else {
                    taken.append(buf);
                }
            });
            assert!(taken.len() >= LARGE && held() <= LITTLE, "{}", held());
            assert!(write.as_mut().poll(&mut cx).is_ready());
        }

        // Handed over by the writer, whose own buffer is then an old one, or
        // copied behind what is queued.
        assert!(pin!(writer.write_vec(&mut data)).poll(&mut cx).is_pending());
        assert!(data.is_empty() && data.capacity() <= LITTLE);
        let mut roomy = Vec::with_capacity(LARGE);
        transport.outbound(|buf| buf.truncate(1));
        roomy.push(3);
        assert!(pin!(writer.write_vec(&mut roomy)).poll(&mut cx).is_ready());
        assert!(roomy.is_empty() && roomy.capacity() <= LITTLE);
        assert_eq!(transport.state.borrow().outbound, [2, 3]);

        // Thrown away, when the client has gone or the handler gives up.
        let data = vec![4; LARGE];
        assert!(pin!(writer.write(&data)).poll(&mut cx).is_pending());
        transport.close();
        assert!(held() <= LITTLE, "{}", held());
        let (_reader, mut writer, transport) = exchange();
        assert!(pin!(writer.write(&data)).poll(&mut cx).is_pending());
        writer.abort();
        assert!(transport.state.borrow().outbound.capacity() <= LITTLE);
    }

    #[test]
    fn announced_lengths_are_kept() {
        let (_, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        let mut start = |length, body: &[u8]| {
            let (_reader, mut writer, transport) = exchange();
            writer.send_sized_head(StatusCode::OK, HeaderList::new(), length);
            // Without effect: the response has started.
            writer.send_sized_head(StatusCode::CREATED, HeaderList::new(), 99);
            assert_eq!(transport.announced_length(), Some(length));
            let result = pin!(writer.write(body)).poll(&mut cx);
            (writer, transport, result)
        };
        let (writer, transport, result) = start(3, b"abc");
        assert_eq!(result, Poll::Ready(Ok(())));
        writer.finish(None);
        assert!(!transport.is_aborted());
        assert_eq!(transport.complete_length(), Some(3));

        // Too short, whether finished or dropped.
        let (writer, transport, _) = start(4, b"abc");
        writer.finish(None);
        assert!(transport.is_aborted());
        assert!(transport.take_finish().is_none());
        let (writer, transport, _) = start(4, b"abc");
        drop(writer);
        assert!(transport.is_aborted());

        // Too long.
        let (_writer, transport, result) = start(2, b"abc");
        assert_eq!(result, Poll::Ready(Err(Reset)));
        assert!(transport.is_aborted());

        // The answer to HEAD needs no body.
        let (_reader, mut writer, transport) = exchange();
        transport.set_bodyless();
        writer.send_sized_head(StatusCode::OK, HeaderList::new(), 5);
        writer.finish(None);
        assert!(!transport.is_aborted());
        assert!(matches!(transport.take_finish(), Some(None)));

        // Given up, and a recycled state starts clean.
        let (_reader, mut writer, transport) = exchange();
        writer.send_head(StatusCode::OK, HeaderList::new());
        writer.abort();
        assert!(transport.is_aborted());
        drop((_reader, transport));
        let (_reader, _writer, transport) = exchange();
        assert!(!transport.is_aborted());
        assert_eq!(transport.announced_length(), None);
    }

    #[test]
    fn endings() {
        // Dropped before starting: a 500.
        let (_reader, writer, transport) = exchange();
        drop(writer);
        let head = transport.take_head().unwrap();
        assert_eq!(
            (head.status, head.end),
            (StatusCode::INTERNAL_SERVER_ERROR, true)
        );
        assert!(transport.take_finish().is_none());
        assert!(transport.is_drained());

        // Dropped after starting: a clean end.
        let (_reader, mut writer, transport) = exchange();
        writer.send_head(StatusCode::CREATED, HeaderList::new());
        writer.send_head(StatusCode::OK, HeaderList::new());
        drop(writer);
        assert_eq!(transport.take_head().unwrap().status, StatusCode::CREATED);
        assert!(matches!(transport.take_finish(), Some(None)));

        // A head that is the whole response.
        let (_reader, writer, transport) = exchange();
        writer.respond(StatusCode::NOT_FOUND, HeaderList::new());
        let head = transport.take_head().unwrap();
        assert_eq!((head.status, head.end), (StatusCode::NOT_FOUND, true));
        assert!(transport.take_finish().is_none());

        // Writes fail once the stream is gone.
        let (_reader, mut writer, transport) = exchange();
        transport.close();
        let (_, waker) = counter();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(
            pin!(writer.write(b"x")).poll(&mut cx),
            Poll::Ready(Err(Reset))
        );
        assert!(transport.is_drained());
    }
}
