//! The byte stream under a connection: TCP, or TLS over TCP.

use std::io;
use std::net::Shutdown;

use kinetio::buf::IoBuf;
use kinetio::fs::File;
use kinetio::net::TcpStream;

#[cfg(feature = "tls")]
pub(crate) use crate::tls_stream::TlsStream;

/// A connection's byte stream. Reads and writes take `&self` so that one
/// task can do both at once, as HTTP/2 does.
pub(crate) enum Io {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream>),
}

impl Io {
    /// Read some bytes, appending them to `buf`. Zero means the peer has
    /// finished sending.
    pub(crate) async fn read(&self, buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        match self {
            Io::Plain(tcp) => tcp.read(buf).await,
            #[cfg(feature = "tls")]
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
            #[cfg(feature = "tls")]
            Io::Tls(tls) => {
                let result = tls.write_all(buf.as_ref()).await;
                (result, buf)
            }
        }
    }

    /// Send part of `file`, as [`TcpStream::send_file`] does. TLS has to
    /// encrypt it, so it cannot.
    pub(crate) async fn send_file(
        &self,
        file: File,
        pos: u64,
        len: u64,
    ) -> (io::Result<u64>, File) {
        match self {
            Io::Plain(tcp) => tcp.send_file(file, pos, len).await,
            #[cfg(feature = "tls")]
            Io::Tls(_) => (Err(io::ErrorKind::Unsupported.into()), file),
        }
    }

    /// Say goodbye before the connection is dropped. For TLS this sends
    /// `close_notify`, which lets the peer tell a finished response from
    /// a truncated one.
    pub(crate) async fn close(&self) {
        match self {
            Io::Plain(_) => {}
            #[cfg(feature = "tls")]
            Io::Tls(tls) => tls.close().await,
        }
    }

    /// Close the sending half: the peer reads the end of the stream after
    /// what was written, and can still send.
    pub(crate) async fn finish(&self) -> io::Result<()> {
        self.close().await;
        match self {
            Io::Plain(tcp) => tcp.shutdown(Shutdown::Write),
            #[cfg(feature = "tls")]
            Io::Tls(tls) => tls.shutdown(Shutdown::Write),
        }
    }

    /// Whether the stream is encrypted.
    pub(crate) fn is_tls(&self) -> bool {
        !matches!(self, Io::Plain(_))
    }
}
