//! The byte stream under a connection: TCP, or TLS over TCP.

use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::io;
use std::task::{Poll, Waker};
use std::time::Duration;

use kinetio::buf::IoBuf;
use kinetio::net::TcpStream;
use kinetio_http_tls::{ClientConfig, Connection, ServerConfig};

/// Ciphertext read from the socket at a time: one full TLS record.
const TLS_READ: usize = 17 * 1024;
/// Plaintext encrypted and sent at a time, so that a large body is never
/// held twice in memory.
const TLS_WRITE: usize = 64 * 1024;
/// How long a closing connection waits to deliver its goodbye.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// A connection's byte stream. Reads and writes take `&self` so that one
/// task can do both at once, as HTTP/2 does.
pub(crate) enum Io {
    Plain(TcpStream),
    Tls(Box<TlsStream>),
}

impl Io {
    /// A TLS stream over `tcp`, its handshake still to come: the first
    /// read performs it.
    ///
    /// # Errors
    /// If the configuration cannot serve connections.
    pub(crate) fn tls(tcp: TcpStream, config: &ServerConfig) -> io::Result<Io> {
        let tls = Connection::server(config).map_err(io::Error::other)?;
        Ok(Io::Tls(Box::new(TlsStream::new(tcp, tls))))
    }

    /// A client's TLS stream to `host` over `tcp`, once the handshake is
    /// complete.
    ///
    /// # Errors
    /// If the handshake fails: the server's certificate is not trusted
    /// or does not name `host`, or the connection is lost.
    pub(crate) async fn tls_client(
        tcp: TcpStream,
        config: &ClientConfig,
        host: &str,
    ) -> io::Result<Io> {
        let tls = Connection::client(config, host)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let stream = TlsStream::new(tcp, tls);
        stream.handshake().await?;
        Ok(Io::Tls(Box::new(stream)))
    }

    /// Read some bytes, appending them to `buf`. Zero means the peer has
    /// finished sending.
    pub(crate) async fn read(&self, buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        match self {
            Io::Plain(tcp) => tcp.read(buf).await,
            Io::Tls(tls) => tls.read(buf).await,
        }
    }

    /// Write all of `buf`.
    pub(crate) async fn write_all<B>(&self, buf: B) -> (io::Result<()>, B)
    where
        B: IoBuf + AsRef<[u8]>,
    {
        match self {
            Io::Plain(tcp) => tcp.write_all(buf).await,
            Io::Tls(tls) => {
                let result = tls.write_all(buf.as_ref()).await;
                (result, buf)
            }
        }
    }

    /// Say goodbye before the connection is dropped. For TLS this sends
    /// `close_notify`, which lets the peer tell a finished response from
    /// a truncated one.
    pub(crate) async fn close(&self) {
        if let Io::Tls(tls) = self {
            tls.tls.borrow_mut().send_close_notify();
            let _ = kinetio::time::timeout(CLOSE_TIMEOUT, tls.flush()).await;
        }
    }
}

pub(crate) struct TlsStream {
    tcp: TcpStream,
    tls: RefCell<Connection>,
    /// The buffer ciphertext is read into, kept between reads.
    scratch: Cell<Vec<u8>>,
    /// Held while a task writes to the socket: the reader (answering a
    /// handshake or key update) and the writer must not interleave.
    writing: Cell<bool>,
    waiters: RefCell<Vec<Waker>>,
}

/// Releases the write lock.
struct Writing<'a>(&'a TlsStream);

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        self.0.writing.set(false);
        let waiters = std::mem::take(&mut *self.0.waiters.borrow_mut());
        waiters.into_iter().for_each(Waker::wake);
    }
}

impl TlsStream {
    fn new(tcp: TcpStream, tls: Connection) -> TlsStream {
        TlsStream {
            tcp,
            tls: RefCell::new(tls),
            scratch: Cell::new(Vec::new()),
            writing: Cell::new(false),
            waiters: RefCell::new(Vec::new()),
        }
    }

    /// Exchange handshake messages until the connection is ready for
    /// application data. A server's stream does this within its first
    /// read; a client must finish it before writing.
    async fn handshake(&self) -> io::Result<()> {
        loop {
            self.flush().await?;
            if !self.tls.borrow().is_handshaking() {
                return Ok(());
            }
            let mut scratch = self.scratch.take();
            scratch.clear();
            scratch.reserve(TLS_READ);
            let (result, scratch) = self.tcp.read(scratch).await;
            let outcome = match result {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => self.tls.borrow_mut().read_tls(&scratch),
                Err(error) => return Err(error),
            };
            self.scratch.set(scratch);
            if let Err(error) = outcome {
                // Send the alert that says why, then give up.
                let _ = self.flush().await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
        }
    }

    async fn lock(&self) -> Writing<'_> {
        poll_fn(|cx| {
            if self.writing.replace(true) {
                self.waiters.borrow_mut().push(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(())
        })
        .await;
        Writing(self)
    }

    /// Send everything the TLS connection has produced.
    async fn flush(&self) -> io::Result<()> {
        if self.tls.borrow_mut().outgoing().is_empty() {
            return Ok(());
        }
        let _writing = self.lock().await;
        loop {
            let out = std::mem::take(self.tls.borrow_mut().outgoing());
            if out.is_empty() {
                return Ok(());
            }
            let (result, mut out) = self.tcp.write_all(out).await;
            result?;
            // Hand the allocation back unless more was produced meanwhile.
            out.clear();
            let mut tls = self.tls.borrow_mut();
            if tls.outgoing().is_empty() {
                *tls.outgoing() = out;
            }
        }
    }

    async fn read(&self, mut buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        loop {
            {
                let mut tls = self.tls.borrow_mut();
                let plaintext = tls.plaintext();
                if !plaintext.is_empty() {
                    let n = plaintext.len();
                    buf.extend_from_slice(plaintext);
                    plaintext.clear();
                    return (Ok(n), buf);
                }
                if tls.peer_closed() {
                    return (Ok(0), buf);
                }
            }
            let mut scratch = self.scratch.take();
            scratch.clear();
            scratch.reserve(TLS_READ);
            let (result, scratch) = self.tcp.read(scratch).await;
            let outcome = match result {
                Ok(0) => return (Ok(0), buf),
                Ok(_) => self.tls.borrow_mut().read_tls(&scratch),
                Err(error) => return (Err(error), buf),
            };
            self.scratch.set(scratch);
            // Whatever the outcome, there may be something to send: our
            // handshake flight, a key update, or the alert for a failure.
            let flushed = self.flush().await;
            if let Err(error) = outcome {
                return (Err(io::Error::new(io::ErrorKind::InvalidData, error)), buf);
            }
            if let Err(error) = flushed {
                return (Err(error), buf);
            }
        }
    }

    async fn write_all(&self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(TLS_WRITE) {
            if !self.tls.borrow_mut().write(chunk) {
                return Err(io::ErrorKind::NotConnected.into());
            }
            self.flush().await?;
        }
        Ok(())
    }
}
