//! The reading side of an HTTP/1.1 connection, which does not stop while a
//! handler works.
//!
//! A client that gives up closes its connection, and only a read shows
//! that. So while a handler works and nothing is expected of its client, a
//! read waits all the same: the watch. If it ends without a byte the client
//! has gone, and the handler is dropped, as it is over HTTP/2. A client
//! that has only finished sending looks no different and is not told apart,
//! as in Go's `net/http`.
//!
//! The watch stays when the handler has answered, and brings the next
//! request. So a connection makes no more reads than without it. It could
//! not simply be given up either: bytes that arrive for a read that is
//! being dropped are lost, and over TLS the rest of the stream with them.

use std::cell::RefCell;
use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use kinetio_http_core::pool;

use crate::io::Io;

enum Watch {
    /// No read. Its buffer, for the next one.
    Off(Vec<u8>),
    /// A read is to start.
    Wanted(Vec<u8>),
    /// A read waits for the client, and has the buffer.
    Waiting,
    /// The read has ended, and nobody has looked yet.
    Done(io::Result<usize>, Vec<u8>),
}

/// Reads from a connection, one read at a time.
///
/// Besides the buffer of whoever reads, it holds the watch's, of `size`
/// bytes, once a handler has had to wait. Requests that a client sends
/// while an earlier one is being handled are taken up to `size` as well,
/// and one more read; after that nothing is read, and a client that leaves
/// is noticed only when its answer is written.
pub(crate) struct Reader<'a> {
    pub(crate) stream: &'a Io,
    size: usize,
    watch: RefCell<Watch>,
    /// What came while a handler worked: the start of the next requests.
    early: RefCell<Vec<u8>>,
}

impl<'a> Reader<'a> {
    /// `size` must not be zero, or every read would look like the end.
    pub(crate) fn new(stream: &'a Io, size: usize) -> Reader<'a> {
        Reader {
            stream,
            size,
            watch: RefCell::new(Watch::Off(Vec::new())),
            early: RefCell::new(Vec::new()),
        }
    }

    /// Poll `connection`, which reads through this, with the `watch` that
    /// [`Reader::watch`] returned beside it.
    pub(crate) fn poll_beside<F: Future>(
        &self,
        mut watch: Pin<&mut impl Future<Output = Infallible>>,
        connection: Pin<&mut F>,
        cx: &mut Context<'_>,
    ) -> Poll<F::Output> {
        // First, so that the connection sees what it brings in the same
        // round, and always: over TLS a read may have to write something,
        // and the connection's own writes wait until it is done.
        let _ = watch.as_mut().poll(cx);
        let done = connection.poll(cx);
        if done.is_pending() && matches!(*self.watch.borrow(), Watch::Wanted(_)) {
            let _ = watch.poll(cx);
            if matches!(*self.watch.borrow(), Watch::Done(..)) {
                cx.waker().wake_by_ref();
            }
        }
        done
    }

    /// The watch: reads when one is wanted, for as long as the connection
    /// lives.
    pub(crate) async fn watch(&self) -> Infallible {
        loop {
            let mut buf = poll_fn(|_| {
                let mut watch = self.watch.borrow_mut();
                let Watch::Wanted(buf) = &mut *watch else {
                    return Poll::Pending;
                };
                let buf = std::mem::take(buf);
                *watch = Watch::Waiting;
                Poll::Ready(buf)
            })
            .await;
            buf.clear();
            if buf.capacity() < self.size {
                buf.reserve_exact(self.size);
            }
            let (result, buf) = self.stream.read(buf).await;
            self.watch.replace(Watch::Done(result, buf));
        }
    }

    /// Whether no read waits and nothing came early, so that the connection
    /// can be taken from here.
    pub(crate) fn is_quiet(&self) -> bool {
        matches!(*self.watch.borrow(), Watch::Off(_)) && self.early.borrow().is_empty()
    }

    /// Whether the client has gone. To be asked whenever the task is woken
    /// while a handler works; the watch waits from the first time on.
    pub(crate) fn client_has_gone(&self) -> bool {
        let mut watch = self.watch.borrow_mut();
        let mut early = self.early.borrow_mut();
        let buf = match &mut *watch {
            Watch::Done(Ok(n), buf) if *n > 0 => {
                if early.capacity() == 0 {
                    *early = pool::take();
                }
                early.extend_from_slice(buf);
                std::mem::take(buf)
            }
            Watch::Done(..) => return true,
            Watch::Off(buf) => std::mem::take(buf),
            Watch::Wanted(_) | Watch::Waiting => return false,
        };
        *watch = if early.len() < self.size {
            Watch::Wanted(buf)
        } else {
            Watch::Off(buf)
        };
        false
    }

    /// Read some bytes, appending them to `buf`. Zero means the client has
    /// finished sending. What came early is first.
    pub(crate) async fn read(&self, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        let early = std::mem::take(&mut *self.early.borrow_mut());
        if !early.is_empty() {
            buf.extend_from_slice(&early);
            let n = early.len();
            pool::give(early);
            return (Ok(n), buf);
        }
        if matches!(*self.watch.borrow(), Watch::Off(_)) {
            return self.stream.read(buf).await;
        }
        // The watch has a buffer of its own. An idle connection need not
        // hold a second one.
        if buf.is_empty() {
            pool::give(std::mem::take(&mut buf));
        }
        let result = poll_fn(|_| {
            let mut watch = self.watch.borrow_mut();
            let Watch::Done(result, got) = &mut *watch else {
                return Poll::Pending;
            };
            if buf.capacity() == 0 {
                buf = pool::take();
            }
            buf.extend_from_slice(got);
            let result = std::mem::replace(result, Ok(0));
            *watch = Watch::Off(std::mem::take(got));
            Poll::Ready(result)
        })
        .await;
        (result, buf)
    }
}
