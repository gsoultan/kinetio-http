use kinetio_http_core::{HeaderList, StatusCode};

use crate::date::DATE_LEN;

/// The interim response to `Expect: 100-continue`.
pub const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Headers the server writes itself; copies set on a response are skipped so
/// the framing cannot be contradicted.
const RESERVED: [&str; 4] = ["content-length", "connection", "date", "transfer-encoding"];

/// How the body that follows a head is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
    /// By the end of the connection.
    Close,
}

/// Append a response head to `out`.
///
/// `content_length` is the size of the body the resource has, even when the
/// body itself is not sent (a response to HEAD). It is omitted for statuses
/// that never carry a body.
pub fn encode_head(
    out: &mut Vec<u8>,
    status: StatusCode,
    headers: &HeaderList,
    content_length: usize,
    keep_alive: bool,
    date: &[u8; DATE_LEN],
) {
    head(
        out,
        status,
        headers,
        Framing::Length(content_length),
        keep_alive,
        date,
    );
}

/// Append the head of a response whose body is written in pieces: as
/// chunks if `chunked`, or else until the connection closes, which is all
/// an HTTP/1.0 client understands.
pub fn encode_stream_head(
    out: &mut Vec<u8>,
    status: StatusCode,
    headers: &HeaderList,
    chunked: bool,
    keep_alive: bool,
    date: &[u8; DATE_LEN],
) {
    let framing = if chunked {
        Framing::Chunked
    } else {
        Framing::Close
    };
    head(out, status, headers, framing, keep_alive && chunked, date);
}

/// Append a `101 Switching Protocols` head. After it the connection is
/// no longer HTTP: both sides send whatever the new protocol says. The
/// `connection` and `upgrade` headers are the caller's to set.
pub fn encode_upgrade_head(out: &mut Vec<u8>, headers: &HeaderList, date: &[u8; DATE_LEN]) {
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\ndate: ");
    out.extend_from_slice(date);
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers.iter() {
        if ["content-length", "date", "transfer-encoding"]
            .iter()
            .any(|r| r.eq_ignore_ascii_case(name))
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

/// Append one chunk of a chunked body. An empty `data` adds nothing,
/// since an empty chunk would end the body.
pub fn encode_chunk(out: &mut Vec<u8>, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let mut digits = [0u8; 16];
    let mut used = 0;
    let mut n = data.len();
    for slot in digits.iter_mut().rev() {
        *slot = b"0123456789abcdef".get(n & 0xf).copied().unwrap_or(b'0');
        used += 1;
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(16 - used..).unwrap_or(b"0"));
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

/// Append the end of a chunked body, with `trailers` if given.
pub fn encode_last_chunk(out: &mut Vec<u8>, trailers: Option<&HeaderList>) {
    out.extend_from_slice(b"0\r\n");
    for (name, value) in trailers.iter().flat_map(|t| t.iter()) {
        if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name)) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

fn head(
    out: &mut Vec<u8>,
    status: StatusCode,
    headers: &HeaderList,
    framing: Framing,
    keep_alive: bool,
    date: &[u8; DATE_LEN],
) {
    out.reserve(256);
    if status == StatusCode::OK {
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\ndate: ");
    } else {
        out.extend_from_slice(b"HTTP/1.1 ");
        let code = status.as_u16();
        out.extend_from_slice(&[
            b'0' + (code / 100 % 10) as u8,
            b'0' + (code / 10 % 10) as u8,
            b'0' + (code % 10) as u8,
            b' ',
        ]);
        out.extend_from_slice(status.reason().as_bytes());
        out.extend_from_slice(b"\r\ndate: ");
    }
    out.extend_from_slice(date);
    out.extend_from_slice(b"\r\n");
    if !status.is_bodyless() {
        match framing {
            Framing::Length(length) => {
                out.extend_from_slice(b"content-length: ");
                write_usize(out, length);
                out.extend_from_slice(b"\r\n");
            }
            Framing::Chunked => out.extend_from_slice(b"transfer-encoding: chunked\r\n"),
            Framing::Close => {}
        }
    }
    if !keep_alive {
        out.extend_from_slice(b"connection: close\r\n");
    }
    for (name, value) in headers.iter() {
        if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(name)) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}

fn write_usize(out: &mut Vec<u8>, mut n: usize) {
    let mut digits = [b'0'; 20];
    let mut used = 0;
    for slot in digits.iter_mut().rev() {
        *slot = b'0' + (n % 10) as u8;
        used += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(20 - used..).unwrap_or(b"0"));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::date::format_http_date;
    use kinetio_http_core::Response;

    fn encode(resp: Response, len: usize, keep_alive: bool) -> String {
        let mut out = Vec::new();
        let (status, headers, _) = resp.into_parts();
        encode_head(
            &mut out,
            status,
            &headers,
            len,
            keep_alive,
            &format_http_date(0),
        );
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn ok_with_headers() {
        let s = encode(Response::text("hello"), 5, true);
        assert_eq!(
            s,
            "HTTP/1.1 200 OK\r\ndate: Thu, 01 Jan 1970 00:00:00 GMT\r\ncontent-length: 5\r\n\
             content-type: text/plain; charset=utf-8\r\n\r\n"
        );
    }

    #[test]
    fn close_and_reserved_headers() {
        let resp = Response::new(StatusCode::NOT_FOUND)
            .header("Content-Length", "999")
            .header("connection", "keep-alive")
            .header("x-ok", "1");
        let s = encode(resp, 12345678901, false);
        assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(s.contains("content-length: 12345678901\r\n"));
        assert!(s.contains("connection: close\r\n"));
        assert!(!s.contains("999"));
        assert!(!s.contains("keep-alive"));
        assert!(s.ends_with("x-ok: 1\r\n\r\n"));
    }

    #[test]
    fn bodyless_statuses_have_no_content_length() {
        let s = encode(Response::new(StatusCode::NO_CONTENT), 0, true);
        assert!(!s.contains("content-length"));
        let s = encode(Response::new(StatusCode::OK), 0, true);
        assert!(s.contains("content-length: 0\r\n"));
    }

    #[test]
    fn streamed_framing() {
        let date = format_http_date(0);
        let mut out = Vec::new();
        let headers = HeaderList::new();
        encode_stream_head(&mut out, StatusCode::OK, &headers, true, true, &date);
        let head = String::from_utf8(out.clone()).unwrap();
        assert!(head.contains("transfer-encoding: chunked\r\n"), "{head}");
        assert!(!head.contains("content-length") && !head.contains("connection"));

        out.clear();
        encode_stream_head(&mut out, StatusCode::OK, &headers, false, true, &date);
        let head = String::from_utf8(out.clone()).unwrap();
        assert!(head.contains("connection: close\r\n"), "{head}");
        assert!(!head.contains("transfer-encoding") && !head.contains("content-length"));

        out.clear();
        encode_chunk(&mut out, b"");
        encode_chunk(&mut out, b"hello");
        encode_chunk(&mut out, &[b'x'; 0x1a2]);
        let mut trailers = HeaderList::new();
        trailers.insert("x-sum", "7").unwrap();
        trailers.insert("Content-Length", "9").unwrap();
        encode_last_chunk(&mut out, Some(&trailers));
        let mut expected = b"5\r\nhello\r\n1a2\r\n".to_vec();
        expected.extend_from_slice(&[b'x'; 0x1a2]);
        expected.extend_from_slice(b"\r\n0\r\nx-sum: 7\r\n\r\n");
        assert_eq!(out, expected);
    }
}
