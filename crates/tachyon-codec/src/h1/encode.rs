use tachyon_core::{HeaderList, StatusCode};

use crate::date::DATE_LEN;

/// The interim response to `Expect: 100-continue`.
pub const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Headers the server writes itself; copies set on a response are skipped so
/// the framing cannot be contradicted.
const RESERVED: [&str; 4] = ["content-length", "connection", "date", "transfer-encoding"];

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
    out.extend_from_slice(date);
    out.extend_from_slice(b"\r\n");
    if !status.is_bodyless() {
        out.extend_from_slice(b"content-length: ");
        write_usize(out, content_length);
        out.extend_from_slice(b"\r\n");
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
    use tachyon_core::Response;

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
}
