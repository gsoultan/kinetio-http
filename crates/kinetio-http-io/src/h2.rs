//! The HTTP/2 connection driver: moves bytes between kinetio and the
//! [`Connection`] state machine, and runs one task per request.
//!
//! The connection's task both reads and writes. Requests run in their own
//! tasks, so a slow handler never holds up the streams next to it; when
//! one has something to say it wakes the connection's task, which passes
//! it on to the state machine and writes what comes out.

use std::cell::{Cell, RefCell};
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use kinetio::JoinHandle;
use kinetio_http_codec::h2::frame::ErrorCode;
use kinetio_http_codec::h2::{self, Connection, Event, RequestBuf};
use kinetio_http_core::{Method, Request, Version};
use kinetio_http_service::stream::{exchange, BodyReader, ResponseWriter, Transport};
use kinetio_http_service::Service;

use crate::io::Io;
use crate::server::{Config, CoreState};

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 4096;

/// Initial read buffer. Small, so an idle connection holds little memory;
/// it doubles when a read finds it short of space, and is shrunk back when
/// it empties after growing past `KEEP_CAPACITY`.
const READ_BUFFER: usize = 8 * 1024;

/// Initial write buffer, which grows the same way.
const WRITE_BUFFER: usize = 4 * 1024;

/// Buffers that grew beyond this are shrunk once they are empty again.
const KEEP_CAPACITY: usize = 64 * 1024;

/// A streamed response is held back in its handler while the state
/// machine has this much of it queued.
const STREAM_HIGH_WATER: usize = 64 * 1024;

/// A request being handled.
struct Handler {
    stream: u32,
    task: JoinHandle<()>,
    /// The driver's end of the exchange, for a streamed request.
    transport: Option<Transport>,
}

struct Shared {
    conn: Connection,
    /// Wakes the connection's task.
    waker: Option<Waker>,
    /// A write is in flight.
    writing: bool,
    /// Whether this connection is counted in `CoreState::busy`.
    counted: bool,
    handlers: Vec<Handler>,
}

impl Shared {
    /// Count the connection as busy while it has requests in progress or
    /// bytes still to write, so shutdown waits for them.
    fn sync_busy(&mut self, state: &CoreState) {
        let busy = self.conn.active() > 0 || self.writing;
        if busy != self.counted {
            self.counted = busy;
            let n = state.busy.get();
            state.busy.set(if busy {
                n.saturating_add(1)
            } else {
                n.saturating_sub(1)
            });
        }
    }

    fn wake(&self) {
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    fn transport(&self, stream: u32) -> Option<&Transport> {
        self.handlers
            .iter()
            .find(|h| h.stream == stream)
            .and_then(|h| h.transport.as_ref())
    }

    /// Move what the streamed handlers have read and written into the
    /// state machine, and forget the handlers that are done.
    fn pump(&mut self, now: u64) {
        let Shared { conn, handlers, .. } = self;
        handlers.retain(|handler| {
            let Some(transport) = &handler.transport else {
                return !handler.task.is_finished();
            };
            let id = handler.stream;
            let consumed = transport.take_consumed();
            if consumed > 0 {
                conn.release(id, consumed);
            }
            if transport.is_aborted() {
                conn.cancel(id, ErrorCode::Internal);
                transport.close();
            }
            if let Some(head) = transport.take_head() {
                conn.send_head(id, head.status, &head.headers, head.end, now);
            }
            match conn.buffered(id) {
                // Reset, or finished by a head that was the whole response.
                None => transport.close(),
                Some(queued) if queued < STREAM_HIGH_WATER => {
                    transport.outbound(|data| {
                        if !data.is_empty() {
                            conn.send_data(id, data);
                        }
                    });
                    if let Some(trailers) = transport.take_finish() {
                        conn.finish(id, trailers, now);
                    }
                }
                Some(_) => {}
            }
            !(handler.task.is_finished() && transport.is_drained())
        });
    }
}

/// Stops the request tasks and releases the busy count when the connection
/// ends, however it ends.
struct Cleanup {
    shared: Rc<RefCell<Shared>>,
    state: Rc<CoreState>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.shared.try_borrow_mut() {
            for handler in shared.handlers.drain(..) {
                handler.task.abort();
            }
            if shared.counted {
                shared.counted = false;
                self.state.busy.set(self.state.busy.get().saturating_sub(1));
            }
        }
    }
}

fn millis_since(epoch: Instant) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The view of a request head (and body, once there is one) that services
/// are given.
fn view<'a>(req: &'a RequestBuf, body: &'a [u8], peer: Option<SocketAddr>) -> Request<'a> {
    Request::new(
        req.method(),
        req.target(),
        Version::Http2,
        req.headers(),
        body,
    )
    .with_peer(peer)
}

/// Run one request and hand its response to the connection.
async fn handle<S: Service>(
    shared: Rc<RefCell<Shared>>,
    service: Rc<S>,
    req: RequestBuf,
    peer: Option<SocketAddr>,
    epoch: Instant,
) {
    let stream = req.stream();
    let head_only = req.method() == Method::Head;
    // A panic becomes a 500 on this stream; the other streams of the
    // connection are unaffected.
    let (response, _panicked) = crate::conn::call(&*service, view(&req, req.body(), peer)).await;
    let mut shared = shared.borrow_mut();
    shared.conn.set_date(&crate::date::now());
    shared
        .conn
        .respond(stream, response, head_only, millis_since(epoch));
    shared.conn.recycle(req);
    shared.wake();
}

/// Run one streamed request. Its bytes travel through the exchange, which
/// the connection's task pumps.
async fn handle_stream<S: Service>(
    shared: Rc<RefCell<Shared>>,
    service: Rc<S>,
    req: RequestBuf,
    body: BodyReader,
    response: ResponseWriter,
    transport: Transport,
    peer: Option<SocketAddr>,
) {
    let request = view(&req, &[], peer);
    if request.method() == Method::Head {
        transport.set_bodyless();
    }
    let outcome = crate::conn::catch(pin!(service.call_stream(request, body, response))).await;
    if outcome.is_err() {
        // The response may be half sent; a clean end would pass it off as
        // complete.
        transport.abort();
    }
    let mut shared = shared.borrow_mut();
    shared.conn.recycle(req);
    shared.wake();
}

#[cfg(test)]
pub(crate) fn size_of_a_stream<S: Service>() -> usize {
    crate::conn::size_of_seven(handle_stream::<S>)
}

/// Serve an HTTP/2 connection whose first bytes, starting with the client
/// preface, are already in `buf`.
pub(crate) async fn serve<S: Service + 'static>(
    stream: &Io,
    peer: Option<SocketAddr>,
    service: Rc<S>,
    config: Config,
    state: Rc<CoreState>,
    mut buf: Vec<u8>,
) {
    let epoch = Instant::now();
    let limits = h2::Config {
        max_concurrent_streams: config.max_concurrent_streams,
        max_header_list: config.max_head_size,
        max_body: config.max_body_size,
        request_timeout_ms: u64::try_from(config.request_timeout.as_millis()).unwrap_or(u64::MAX),
        idle_timeout_ms: u64::try_from(config.keep_alive_timeout.as_millis()).unwrap_or(u64::MAX),
    };
    let shared = Rc::new(RefCell::new(Shared {
        conn: Connection::new(limits, 0),
        waker: None,
        writing: false,
        counted: false,
        handlers: Vec::new(),
    }));
    let _cleanup = Cleanup {
        shared: shared.clone(),
        state: state.clone(),
    };
    // Set when the writer changes what the reader's timer should wait for.
    let rearm = Cell::new(false);
    let (shared, state, rearm) = (&shared, &*state, &rearm);

    let reader = async {
        buf.reserve(READ_BUFFER.saturating_sub(buf.len()));
        let mut timer = pin!(kinetio::time::sleep(Duration::ZERO));
        loop {
            {
                let mut s = shared.borrow_mut();
                s.conn.set_date(&crate::date::now());
                let used = s.conn.receive_with(&buf, millis_since(epoch), &mut |req| {
                    service.is_stream(&view(req, &[], peer))
                });
                buf.drain(..used.min(buf.len()));
            }
            loop {
                let mut s = shared.borrow_mut();
                let Some(event) = s.conn.poll_event() else {
                    break;
                };
                match event {
                    Event::Request(req) => {
                        let stream = req.stream();
                        drop(s);
                        let task = kinetio::spawn(handle(
                            shared.clone(),
                            service.clone(),
                            req,
                            peer,
                            epoch,
                        ));
                        shared.borrow_mut().handlers.push(Handler {
                            stream,
                            task,
                            transport: None,
                        });
                    }
                    Event::Open(req) => {
                        let stream = req.stream();
                        let waker = s.waker.clone();
                        drop(s);
                        let (body, response, transport) = exchange();
                        transport.set_waker(waker);
                        let task = kinetio::spawn(handle_stream(
                            shared.clone(),
                            service.clone(),
                            req,
                            body,
                            response,
                            transport.clone(),
                            peer,
                        ));
                        shared.borrow_mut().handlers.push(Handler {
                            stream,
                            task,
                            transport: Some(transport),
                        });
                    }
                    Event::Data(stream) => {
                        if let Some(transport) = s.transport(stream).cloned() {
                            transport.deliver(|into| s.conn.read(stream, into));
                        }
                    }
                    Event::End(stream) => {
                        if let Some(transport) = s.transport(stream) {
                            transport.end();
                        }
                    }
                    Event::Reset(stream) => {
                        // The client no longer wants the answer: stop
                        // working on it.
                        if let Some(at) = s.handlers.iter().position(|h| h.stream == stream) {
                            let handler = s.handlers.swap_remove(at);
                            handler.task.abort();
                            if let Some(transport) = handler.transport {
                                transport.close();
                            }
                        }
                    }
                }
            }
            shared.borrow_mut().sync_busy(state);

            if buf.is_empty() && buf.capacity() > KEEP_CAPACITY {
                buf = Vec::with_capacity(READ_BUFFER);
            } else if buf.capacity() - buf.len() < MIN_READ {
                // Double, so a partial frame of any size fits in a few reads.
                buf.reserve(buf.capacity().max(READ_BUFFER));
            }
            // The read is never dropped while the connection lives (that
            // could lose bytes); timeouts are handled around it.
            let mut read = pin!(stream.read(buf));
            let (result, back) = poll_fn(|cx| loop {
                if let Poll::Ready(done) = read.as_mut().poll(cx) {
                    return Poll::Ready(done);
                }
                let Some(deadline) = shared.borrow().conn.deadline() else {
                    return Poll::Pending;
                };
                let at = epoch + Duration::from_millis(deadline);
                if timer.deadline() != at {
                    timer.as_mut().reset(at);
                }
                if timer.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let mut s = shared.borrow_mut();
                s.conn.set_date(&crate::date::now());
                s.conn.handle_timeout(millis_since(epoch).max(deadline));
            })
            .await;
            buf = back;
            if !matches!(result, Ok(n) if n > 0) {
                return;
            }
        }
    };

    let writer = async {
        let mut out = Vec::with_capacity(WRITE_BUFFER);
        loop {
            out.clear();
            if out.capacity() > KEEP_CAPACITY {
                out = Vec::with_capacity(WRITE_BUFFER);
            }
            let finished = {
                let mut s = shared.borrow_mut();
                let now = millis_since(epoch);
                if state.draining.get() {
                    s.conn.go_away();
                }
                let before = s.conn.deadline();
                s.conn.set_date(&crate::date::now());
                s.pump(now);
                s.conn.transmit(&mut out, now);
                if s.conn.deadline() != before {
                    rearm.set(true);
                }
                s.writing = !out.is_empty();
                s.sync_busy(state);
                s.conn.is_finished()
            };
            if out.is_empty() {
                if finished {
                    return;
                }
                // Sleep until the task is woken: by a handler, or by the
                // reader making progress in this same task.
                let mut woken = false;
                poll_fn(|_| {
                    if std::mem::replace(&mut woken, true) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                continue;
            }
            // A peer that will not take 64 KiB within the request timeout
            // is gone or stalling.
            match kinetio::time::timeout(config.request_timeout, stream.write_all(out)).await {
                Ok((Ok(()), back)) => out = back,
                _ => return,
            }
        }
    };

    let (mut reader, mut writer) = (pin!(reader), pin!(writer));
    poll_fn(|cx| {
        {
            let mut s = shared.borrow_mut();
            if !s.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                s.waker = Some(cx.waker().clone());
                for handler in &s.handlers {
                    if let Some(transport) = &handler.transport {
                        transport.set_waker(s.waker.clone());
                    }
                }
            }
        }
        loop {
            if reader.as_mut().poll(cx).is_ready() || writer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(());
            }
            if !rearm.replace(false) {
                return Poll::Pending;
            }
        }
    })
    .await;
}
