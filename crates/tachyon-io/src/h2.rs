//! The HTTP/2 connection driver: moves bytes between kinetio and the
//! [`Connection`] state machine, and runs one task per request.
//!
//! The connection's task both reads and writes. Requests run in their own
//! tasks, so a slow handler never holds up the streams next to it; when
//! one finishes it hands its response to the state machine and wakes the
//! connection's task to write it.

use std::cell::{Cell, RefCell};
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use kinetio::net::TcpStream;
use kinetio::JoinHandle;
use tachyon_codec::h2::{self, Connection, Event, RequestBuf};
use tachyon_core::{Method, Request, Version};
use tachyon_service::Service;

use crate::server::{Config, CoreState};

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 4096;

/// Initial read buffer: one full frame and then some.
const READ_BUFFER: usize = 32 * 1024;

struct Shared {
    conn: Connection,
    /// Wakes the connection's task.
    waker: Option<Waker>,
    /// The state machine may have something to send.
    dirty: bool,
    /// A write is in flight.
    writing: bool,
    /// Whether this connection is counted in `CoreState::busy`.
    counted: bool,
    /// The task of every request being handled.
    handlers: Vec<(u32, JoinHandle<()>)>,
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

    fn wake(&mut self) {
        self.dirty = true;
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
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
            for (_, handler) in shared.handlers.drain(..) {
                handler.abort();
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

/// Run one request and hand its response to the connection.
async fn handle<S: Service>(
    shared: Rc<RefCell<Shared>>,
    service: Rc<S>,
    req: RequestBuf,
    peer: SocketAddr,
    epoch: Instant,
) {
    let stream = req.stream();
    let head_only = req.method() == Method::Head;
    // A panic becomes a 500 on this stream; the other streams of the
    // connection are unaffected.
    let (response, _panicked) = {
        let request = Request::new(
            req.method(),
            req.target(),
            Version::Http2,
            req.headers(),
            req.body(),
        )
        .with_peer(Some(peer));
        crate::conn::call(&*service, request).await
    };
    let mut shared = shared.borrow_mut();
    shared.conn.set_date(&crate::date::now());
    shared
        .conn
        .respond(stream, response, head_only, millis_since(epoch));
    shared.conn.recycle(req);
    shared.wake();
}

/// Serve an HTTP/2 connection whose first bytes, starting with the client
/// preface, are already in `buf`.
pub(crate) async fn serve<S: Service + 'static>(
    stream: TcpStream,
    peer: SocketAddr,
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
        dirty: true,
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
    let (stream, shared, state, rearm) = (&stream, &shared, &*state, &rearm);

    let reader = async {
        buf.reserve(READ_BUFFER.saturating_sub(buf.len()));
        let mut timer = pin!(kinetio::time::sleep(Duration::ZERO));
        loop {
            {
                let mut s = shared.borrow_mut();
                s.conn.set_date(&crate::date::now());
                let used = s.conn.receive(&buf, millis_since(epoch));
                buf.drain(..used.min(buf.len()));
                s.dirty = true;
            }
            loop {
                let event = shared.borrow_mut().conn.poll_event();
                match event {
                    None => break,
                    Some(Event::Request(req)) => {
                        let id = req.stream();
                        let task = kinetio::spawn(handle(
                            shared.clone(),
                            service.clone(),
                            req,
                            peer,
                            epoch,
                        ));
                        shared.borrow_mut().handlers.push((id, task));
                    }
                    Some(Event::Reset(id)) => {
                        // The client no longer wants the answer: stop
                        // working on it.
                        let mut s = shared.borrow_mut();
                        if let Some(at) = s.handlers.iter().position(|(h, _)| *h == id) {
                            s.handlers.swap_remove(at).1.abort();
                        }
                    }
                }
            }
            shared.borrow_mut().sync_busy(state);

            if buf.capacity() - buf.len() < MIN_READ {
                buf.reserve(READ_BUFFER);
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
                s.dirty = true;
            })
            .await;
            buf = back;
            if !matches!(result, Ok(n) if n > 0) {
                return;
            }
        }
    };

    let writer = async {
        let mut out = Vec::with_capacity(16 * 1024);
        loop {
            out.clear();
            let finished = {
                let mut s = shared.borrow_mut();
                if state.draining.get() {
                    s.conn.go_away();
                }
                s.handlers.retain(|(_, task)| !task.is_finished());
                let before = s.conn.deadline();
                s.dirty = false;
                s.conn.transmit(&mut out, millis_since(epoch));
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
                poll_fn(|_| {
                    if shared.borrow().dirty {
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
