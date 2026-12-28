//! Files as response bodies.

use std::io;

use kinetio::fs::File;
use kinetio_http_core::pool;
use kinetio_http_service::stream::ResponseWriter;

/// How much is read at a time where the kernel cannot do it all.
const PIECE: usize = 64 * 1024;

/// Send `len` bytes of `file` from `pos` as the next part of the response,
/// then close the file.
///
/// Over HTTP/1.1 without TLS, in a response with an [announced
/// length](ResponseWriter::send_sized_head), the kernel sends them without
/// copying them through this process. That pays off from a hundred KiB or
/// so, see [`TcpStream::send_file`](kinetio::net::TcpStream::send_file).
/// Otherwise they are read and [written](ResponseWriter::write_vec) in
/// pieces.
///
/// # Errors
/// [`ConnectionReset`](io::ErrorKind::ConnectionReset) if the stream is
/// gone, [`UnexpectedEof`](io::ErrorKind::UnexpectedEof) if the file is
/// shorter, or why reading or sending failed. The handler should then stop,
/// which cuts off a response with an announced length.
pub async fn write_file(
    out: &mut ResponseWriter,
    file: File,
    pos: u64,
    len: u64,
) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    // Elsewhere it would read and write just as below.
    #[cfg(unix)]
    if out.sends_files() {
        return out.send_file(file.into(), pos, len).await;
    }
    let mut buf = pool::take();
    let result = copy(out, &file, pos, len, &mut buf).await;
    pool::give(buf);
    result
}

async fn copy(
    out: &mut ResponseWriter,
    file: &File,
    mut pos: u64,
    mut len: u64,
    buf: &mut Vec<u8>,
) -> io::Result<()> {
    while len > 0 {
        let piece = usize::try_from(len).map_or(PIECE, |len| len.min(PIECE));
        buf.clear();
        buf.reserve_exact(piece);
        let (read, back) = file.read_at(std::mem::take(buf), pos).await;
        *buf = back;
        read?;
        buf.truncate(piece);
        if buf.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        pos += buf.len() as u64;
        len -= buf.len() as u64;
        out.write_vec(buf).await?;
    }
    Ok(())
}
