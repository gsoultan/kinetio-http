//! An HTTP/2 client connection on kinetio: one connection carrying many
//! requests at once, each a stream that can be written and read as it
//! goes. It is what a gRPC channel runs on.
//!
//! The connection's own task reads and writes the socket; the streams
//! talk to it through the [`ClientConnection`] state machine they share.

use std::cell::{Cell, RefCell};
use std::future::{poll_fn, Future};
use std::io;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use kinetio::JoinHandle;
use kinetio_http_codec::h1::Url;
use kinetio_http_codec::h2::{
    ClientConfig as H2Config, ClientConnection, ClientEvent, OpenError, RequestHead,
};
use kinetio_http_core::{pool, HeaderList, StatusCode};

use crate::client::{dial, ClientError};
use crate::io::Io;
use crate::tls::{self, ClientConfig};

/// Least free space in the read buffer before a read.
const MIN_READ: usize = 16 * 1024;

/// A stream's writes wait while this much of its body is queued.
const HIGH_WATER: usize = 64 * 1024;

/// What a stream records when the connection under it was lost: not an
/// HTTP/2 error code.
const LOST: u32 = u32::MAX;

/// The error for a stream ended with `code`.
fn reset_error(code: u32) -> ClientError {
    if code == LOST {
        ClientError::Io(io::ErrorKind::ConnectionReset.into())
    } else {
        ClientError::Reset(code)
    }
}

#[derive(Default)]
struct StreamState {
    id: u32,
    head: Option<(StatusCode, HeaderList)>,
    trailers: Option<HeaderList>,
    ended: bool,
    reset: Option<u32>,
    /// The task waiting for the response.
    waker: Option<Waker>,
    /// The task waiting to write more of the request, which may be
    /// another than the one reading.
    send_waker: Option<Waker>,
}

impl StreamState {
    fn wake(&mut self) {
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.send_waker.take() {
            waker.wake();
        }
    }
}

struct Shared {
    conn: ClientConnection,
    streams: Vec<StreamState>,
    /// The connection's task.
    waker: Option<Waker>,
    /// Requests waiting for the server to allow another stream.
    waiting: Vec<Waker>,
    /// The connection is gone: lost, failed or closed.
    dead: bool,
}

impl Shared {
    fn wake(&self) {
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    fn state(&mut self, id: u32) -> Option<&mut StreamState> {
        self.streams.iter_mut().find(|s| s.id == id)
    }

    fn wake_streams(&mut self) {
        for stream in &mut self.streams {
            stream.wake();
        }
        for waker in self.waiting.drain(..) {
            waker.wake();
        }
    }

    /// Pass the state machine's events on to the streams.
    fn dispatch(&mut self) {
        while let Some(event) = self.conn.poll_event() {
            let id = match &event {
                ClientEvent::Head(id, ..)
                | ClientEvent::Data(id)
                | ClientEvent::Trailers(id, _)
                | ClientEvent::End(id)
                | ClientEvent::Reset(id, _) => *id,
            };
            let Some(stream) = self.state(id) else {
                continue;
            };
            match event {
                ClientEvent::Head(_, status, headers) => stream.head = Some((status, headers)),
                ClientEvent::Data(_) => {}
                ClientEvent::Trailers(_, trailers) => stream.trailers = Some(trailers),
                ClientEvent::End(_) => stream.ended = true,
                ClientEvent::Reset(_, code) => {
                    stream.reset.get_or_insert(code as u32);
                }
            }
            stream.wake();
        }
        // A stream may have ended, making room for a waiting request.
        for waker in self.waiting.drain(..) {
            waker.wake();
        }
    }

    fn kill(&mut self) {
        self.dead = true;
        // Events already received are kept; whatever was still open was
        // cut off by the loss.
        self.dispatch();
        for stream in &mut self.streams {
            if !stream.ended && stream.reset.is_none() {
                stream.reset = Some(LOST);
            }
        }
        self.conn.lost();
        self.dispatch();
        self.wake_streams();
    }
}

struct Inner {
    shared: Rc<RefCell<Shared>>,
    task: JoinHandle<()>,
    scheme: &'static str,
    authority: String,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One HTTP/2 connection to a server, shared by any number of requests at
/// once. Cloning it is cheap and shares the connection.
///
/// It belongs to the core that made it, like everything on a
/// thread-per-core runtime.
#[derive(Clone)]
pub struct Http2Client {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Http2Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2Client")
            .field("authority", &self.inner.authority)
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

impl Http2Client {
    /// Connect to the server at `url` (`http://host:port` or
    /// `https://host:port`; a path is ignored). Over TLS the server's
    /// certificate is checked against `tls`, or the system's roots when
    /// that is `None`, and `h2` is offered with ALPN.
    ///
    /// # Errors
    /// If the URL is unusable, or the connection or handshake fails.
    pub async fn connect(url: &str, tls: Option<ClientConfig>) -> Result<Http2Client, ClientError> {
        Http2Client::connect_with(url, tls, Duration::from_secs(10)).await
    }

    /// [`Http2Client::connect`], giving up after `limit`.
    ///
    /// # Errors
    /// As for [`Http2Client::connect`].
    pub async fn connect_with(
        url: &str,
        tls: Option<ClientConfig>,
        limit: Duration,
    ) -> Result<Http2Client, ClientError> {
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
                    .alpn(&[b"h2"])
                    .map_err(|_| ClientError::InvalidRequest("bad ALPN protocol"))?,
            )
        } else {
            None
        };
        let io = dial(url.host, url.port, tls.as_ref(), None, limit).await?;
        let shared = Rc::new(RefCell::new(Shared {
            conn: ClientConnection::new(H2Config::default()),
            streams: Vec::new(),
            waker: None,
            waiting: Vec::new(),
            dead: false,
        }));
        let task = kinetio::spawn(drive(io, shared.clone()));
        Ok(Http2Client {
            inner: Rc::new(Inner {
                shared,
                task,
                scheme: if url.secure { "https" } else { "http" },
                authority: url.authority(),
            }),
        })
    }

    /// Whether the connection can still take new requests.
    #[must_use]
    pub fn is_open(&self) -> bool {
        let shared = self.inner.shared.borrow();
        !shared.dead && shared.conn.is_open()
    }

    /// Start a request: `method` on `path`, with `headers` (lowercase
    /// names). With `end_stream` the request has no body; otherwise write
    /// it with [`Http2Stream::write`] and end it with
    /// [`Http2Stream::finish`]. Waits while the server allows no more
    /// requests at once.
    ///
    /// # Errors
    /// If the connection is closed or lost.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &HeaderList,
        end_stream: bool,
    ) -> Result<Http2Stream, ClientError> {
        self.open(method, &self.inner.authority, path, headers, end_stream)
            .await
    }

    /// [`Http2Client::request`] with `authority` as the request's
    /// `:authority` in place of the connected server's: what a reverse
    /// proxy does to pass on the host its own client asked for. The
    /// connection still goes to the server it was made to.
    ///
    /// # Errors
    /// If `authority` is empty or holds characters a host and port cannot,
    /// or if the connection is closed or lost.
    pub async fn request_to(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        headers: &HeaderList,
        end_stream: bool,
    ) -> Result<Http2Stream, ClientError> {
        if authority.is_empty()
            || !authority
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~:[]%!$&'()*+,;=@".contains(&b))
        {
            return Err(ClientError::InvalidRequest("unusable authority"));
        }
        self.open(method, authority, path, headers, end_stream)
            .await
    }

    async fn open(
        &self,
        method: &str,
        authority: &str,
        path: &str,
        headers: &HeaderList,
        end_stream: bool,
    ) -> Result<Http2Stream, ClientError> {
        let head = RequestHead {
            method,
            scheme: self.inner.scheme,
            authority,
            path,
        };
        let id = poll_fn(|cx| {
            let mut shared = self.inner.shared.borrow_mut();
            if shared.dead {
                return Poll::Ready(Err(reset_error(LOST)));
            }
            match shared.conn.open(&head, headers.iter(), end_stream) {
                Ok(id) => {
                    shared.streams.push(StreamState {
                        id,
                        ..StreamState::default()
                    });
                    shared.wake();
                    Poll::Ready(Ok(id))
                }
                Err(OpenError::Busy) => {
                    shared.waiting.push(cx.waker().clone());
                    Poll::Pending
                }
                // Refused before it was sent: safe to retry elsewhere.
                Err(OpenError::Closed) => Poll::Ready(Err(ClientError::Reset(7))),
            }
        })
        .await?;
        Ok(Http2Stream {
            inner: self.inner.clone(),
            id,
            finished: Cell::new(end_stream),
        })
    }
}

/// One request and its response on an [`Http2Client`]. Dropping it
/// before the exchange is over cancels the request.
///
/// Its methods take `&self`, so the request body can be written while the
/// response is read, from two futures on the same task: a proxy relaying
/// a bidirectional stream does both at once.
pub struct Http2Stream {
    inner: Rc<Inner>,
    id: u32,
    finished: Cell<bool>,
}

impl std::fmt::Debug for Http2Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http2Stream").field("id", &self.id).finish()
    }
}

impl Drop for Http2Stream {
    fn drop(&mut self) {
        if let Ok(mut shared) = self.inner.shared.try_borrow_mut() {
            shared.conn.close(self.id);
            shared.streams.retain(|s| s.id != self.id);
            shared.wake();
            for waker in shared.waiting.drain(..) {
                waker.wake();
            }
        }
    }
}

impl Http2Stream {
    /// Send `data` as more of the request body, waiting while the server
    /// is behind.
    ///
    /// # Errors
    /// If the stream was reset or the connection lost.
    pub async fn write(&self, data: &[u8]) -> Result<(), ClientError> {
        if self.finished.get() {
            return Err(ClientError::InvalidRequest("the request body was finished"));
        }
        let mut data = Some(data.to_vec());
        poll_fn(|cx| {
            let mut shared = self.inner.shared.borrow_mut();
            let id = self.id;
            let state = shared.state(id).ok_or_else(|| reset_error(LOST))?;
            if let Some(code) = state.reset {
                return Poll::Ready(Err(reset_error(code)));
            }
            match shared.conn.buffered(id) {
                None => Poll::Ready(Err(reset_error(LOST))),
                Some(queued) if queued < HIGH_WATER => {
                    if let Some(mut bytes) = data.take() {
                        shared.conn.send_data(id, &mut bytes);
                    }
                    shared.wake();
                    Poll::Ready(Ok(()))
                }
                Some(_) => {
                    if let Some(state) = shared.state(id) {
                        state.send_waker = Some(cx.waker().clone());
                    }
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// End the request body.
    pub fn finish(&self) {
        if !self.finished.replace(true) {
            let mut shared = self.inner.shared.borrow_mut();
            shared.conn.finish(self.id);
            shared.wake();
        }
    }

    /// Wait for the response head: the status and headers.
    ///
    /// # Errors
    /// If the stream was reset or the connection lost before it came.
    pub async fn response(&self) -> Result<(StatusCode, HeaderList), ClientError> {
        poll_fn(|cx| {
            let mut shared = self.inner.shared.borrow_mut();
            let state = shared.state(self.id).ok_or_else(|| reset_error(LOST))?;
            if let Some(head) = state.head.take() {
                return Poll::Ready(Ok(head));
            }
            if let Some(code) = state.reset {
                return Poll::Ready(Err(reset_error(code)));
            }
            if state.ended {
                return Poll::Ready(Err(ClientError::InvalidResponse));
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// Read more of the response body, appending it to `buf`. Zero means
    /// the body is complete; the trailers, if any, are then in
    /// [`Http2Stream::trailers`].
    ///
    /// # Errors
    /// If the stream was reset or the connection lost.
    pub async fn read(&self, buf: &mut Vec<u8>) -> Result<usize, ClientError> {
        poll_fn(|cx| {
            let mut shared = self.inner.shared.borrow_mut();
            let id = self.id;
            let before = buf.len();
            shared.conn.read(id, buf);
            let n = buf.len() - before;
            if n > 0 {
                shared.conn.release(id, n);
                shared.wake();
                return Poll::Ready(Ok(n));
            }
            let state = shared.state(id).ok_or_else(|| reset_error(LOST))?;
            if let Some(code) = state.reset {
                return Poll::Ready(Err(reset_error(code)));
            }
            if state.ended {
                return Poll::Ready(Ok(0));
            }
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    /// The trailers, once [`Http2Stream::read`] has returned zero, if the
    /// server sent any.
    pub fn trailers(&self) -> Option<HeaderList> {
        let mut shared = self.inner.shared.borrow_mut();
        shared.state(self.id).and_then(|s| s.trailers.take())
    }
}

/// The connection's task: read and write until the connection ends.
async fn drive(io: Io, shared: Rc<RefCell<Shared>>) {
    let shared = &shared;
    let io = &io;
    let reader = async {
        let mut buf = Vec::with_capacity(2 * MIN_READ);
        loop {
            if buf.capacity() - buf.len() < MIN_READ {
                buf.reserve(2 * MIN_READ);
            }
            let (result, back) = io.read(buf).await;
            buf = back;
            if !matches!(result, Ok(n) if n > 0) {
                return;
            }
            let mut s = shared.borrow_mut();
            let used = s.conn.receive(&buf);
            buf.drain(..used.min(buf.len()));
            s.dispatch();
            if s.conn.error().is_some() {
                // The GOAWAY is still to be written.
                s.wake();
            }
            s.wake();
        }
    };
    let writer = async {
        let mut out = Vec::with_capacity(16 * 1024);
        loop {
            out.clear();
            pool::trim(&mut out);
            let failed = {
                let mut s = shared.borrow_mut();
                s.conn.transmit(&mut out);
                // Room may have opened up for a waiting write.
                for stream in &mut s.streams {
                    stream.wake();
                }
                s.conn.error().is_some()
            };
            if out.is_empty() {
                if failed {
                    return;
                }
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
            match io.write_all(out).await {
                (Ok(()), back) => out = back,
                _ => return,
            }
            if failed {
                return;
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
        if reader.as_mut().poll(cx).is_ready() || writer.as_mut().poll(cx).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    shared.borrow_mut().kill();
    io.close().await;
}
