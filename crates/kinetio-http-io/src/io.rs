//! The byte stream under a connection: TCP, TLS over TCP, or a Unix socket.

use std::io;

use kinetio::buf::IoBuf;
use kinetio::fs::File;
use kinetio::net::TcpStream;
#[cfg(unix)]
use kinetio::net::UnixStream;

#[cfg(feature = "tls")]
pub(crate) use crate::tls_stream::TlsStream;

/// A connection's byte stream. Reads and writes take `&self` so that one
/// task can do both at once, as HTTP/2 does.
pub(crate) enum Io {
    Plain(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream>),
}

impl Io {
    /// Read some bytes, appending them to `buf`. Zero means the peer has
    /// finished sending.
    pub(crate) async fn read(&self, buf: Vec<u8>) -> (io::Result<usize>, Vec<u8>) {
        match self {
            Io::Plain(tcp) => tcp.read(buf).await,
            #[cfg(unix)]
            Io::Unix(unix) => unix.read(buf).await,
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
            #[cfg(unix)]
            Io::Unix(unix) => unix.write_all(buf).await,
            #[cfg(feature = "tls")]
            Io::Tls(tls) => {
                let result = tls.write_all(buf.as_ref()).await;
                (result, buf)
            }
        }
    }

    /// Write some of `buf`, as much as one write takes.
    pub(crate) async fn write<B>(&self, buf: B) -> (io::Result<usize>, B)
    where
        B: IoBuf + AsRef<[u8]>,
    {
        match self {
            Io::Plain(tcp) => tcp.write(buf).await,
            #[cfg(unix)]
            Io::Unix(unix) => unix.write(buf).await,
            #[cfg(feature = "tls")]
            Io::Tls(tls) => {
                let len = buf.as_ref().len();
                let result = tls.write_all(buf.as_ref()).await;
                (result.map(|()| len), buf)
            }
        }
    }

    /// Send part of `file`, as [`TcpStream::send_file`] does. Only for
    /// streams that [take files](Io::takes_files).
    pub(crate) async fn send_file(
        &self,
        file: File,
        pos: u64,
        len: u64,
    ) -> (io::Result<u64>, File) {
        match self {
            Io::Plain(tcp) => tcp.send_file(file, pos, len).await,
            #[cfg(any(unix, feature = "tls"))]
            _ => (Err(io::ErrorKind::Unsupported.into()), file),
        }
    }

    /// Say goodbye before the connection is dropped. For TLS this sends
    /// `close_notify`, which lets the peer tell a finished response from
    /// a truncated one.
    pub(crate) async fn close(&self) {
        match self {
            Io::Plain(_) => {}
            #[cfg(unix)]
            Io::Unix(_) => {}
            #[cfg(feature = "tls")]
            Io::Tls(tls) => tls.close().await,
        }
    }

    /// Whether the stream is encrypted.
    pub(crate) fn is_tls(&self) -> bool {
        match self {
            Io::Plain(_) => false,
            #[cfg(unix)]
            Io::Unix(_) => false,
            #[cfg(feature = "tls")]
            Io::Tls(_) => true,
        }
    }

    /// Whether [`Io::send_file`] works. TLS has to encrypt what it sends,
    /// and kinetio has no such call for Unix sockets.
    pub(crate) fn takes_files(&self) -> bool {
        matches!(self, Io::Plain(_))
    }
}
