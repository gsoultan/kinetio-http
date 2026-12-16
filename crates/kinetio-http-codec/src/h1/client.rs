//! The client's side of HTTP/1.1: URLs, request heads and response heads.

use kinetio_http_core::{is_token_byte, is_value_byte, HeaderList, Method, StatusCode, Version};

use super::parse::parse_content_length;
use super::{find_crlf, ParseError};

/// Headers the client writes itself; copies in a request's own headers
/// are skipped so that the framing cannot be contradicted.
const RESERVED: [&str; 3] = ["host", "content-length", "transfer-encoding"];

/// An `http` or `https` URL, split into what a request needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url<'a> {
    /// Whether the scheme is `https`.
    pub secure: bool,
    /// The host: a name, an IPv4 address, or an IPv6 address without
    /// its brackets.
    pub host: &'a str,
    /// The port, given or implied by the scheme.
    pub port: u16,
    /// The path and query, `/` at the least; the fragment is dropped.
    pub target: &'a str,
}

impl<'a> Url<'a> {
    /// Parse `url`. Only absolute `http` and `https` URLs are accepted,
    /// without user names or passwords, and with no character a request
    /// line cannot carry.
    #[must_use]
    pub fn parse(url: &'a str) -> Option<Url<'a>> {
        let (secure, rest) = if let Some(rest) = strip_prefix_ignore_case(url, "https://") {
            (true, rest)
        } else {
            (false, strip_prefix_ignore_case(url, "http://")?)
        };
        let rest = rest.split('#').next().unwrap_or("");
        if !rest.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return None;
        }
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, target) = rest.split_at(authority_end);
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, after) = bracketed.split_once(']')?;
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                return None;
            }
            (host, after.strip_prefix(':'))
        } else {
            match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let valid_name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
        if host.is_empty() || (!authority.starts_with('[') && !host.bytes().all(valid_name)) {
            return None;
        }
        let port = match port {
            None | Some("") => {
                if secure {
                    443
                } else {
                    80
                }
            }
            Some(port) if port.bytes().all(|b| b.is_ascii_digit()) => port.parse().ok()?,
            Some(_) => return None,
        };
        let target = if target.is_empty() { "/" } else { target };
        // A query without a path is a query on the root.
        if target.starts_with('?') {
            return None;
        }
        Some(Url {
            secure,
            host,
            port,
            target,
        })
    }

    /// The value of the `host` header: the host, and the port if it is
    /// not the scheme's default.
    #[must_use]
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.to_owned()
        };
        let default = if self.secure { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn strip_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))
        .flatten()
}

/// Append a request head. `body_len` is the size of the body that
/// follows; methods that usually carry one say so even when it is empty.
pub fn encode_request_head(
    out: &mut Vec<u8>,
    method: Method,
    target: &str,
    authority: &str,
    headers: &HeaderList,
    body_len: usize,
) {
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nhost: ");
    out.extend_from_slice(authority.as_bytes());
    out.extend_from_slice(b"\r\n");
    if body_len > 0 || matches!(method, Method::Post | Method::Put | Method::Patch) {
        out.extend_from_slice(format!("content-length: {body_len}\r\n").as_bytes());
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

/// How a response body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseFraming {
    /// No body.
    None,
    /// Exactly this many bytes.
    Length(usize),
    /// Chunks; see [`super::ChunkDecoder`].
    Chunked,
    /// Everything until the server closes the connection.
    UntilClose,
}

/// A parsed response head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    /// The status. An interim (1xx) response is followed by another head.
    pub status: StatusCode,
    /// The server's HTTP version.
    pub version: Version,
    /// Bytes the head occupies.
    pub head_len: usize,
    /// How the body is delimited.
    pub framing: ResponseFraming,
    /// Whether the connection can carry another request afterwards.
    pub keep_alive: bool,
}

/// Parse a response head from the start of `buf`, handing each header to
/// `header`. `Ok(None)` means more bytes are needed. `head_request` says
/// whether the request was `HEAD`, whose response has no body whatever
/// its headers say.
///
/// # Errors
/// If the bytes cannot be a valid response, or the head is longer than
/// `max_head`.
pub fn parse_response_head(
    buf: &[u8],
    max_head: usize,
    head_request: bool,
    mut header: impl FnMut(&str, &str),
) -> Result<Option<ResponseHead>, ParseError> {
    let window = buf.get(..buf.len().min(max_head)).unwrap_or(buf);
    let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if window.len() >= max_head {
            Err(ParseError::HeadTooLarge)
        } else {
            Ok(None)
        };
    };
    let head_len = end + 4;

    // Status line: `HTTP/1.1 200 OK`. The reason phrase may be empty.
    let line_end = find_crlf(buf, 0).ok_or(ParseError::Malformed)?;
    let line = buf.get(..line_end).ok_or(ParseError::Malformed)?;
    let version = match line.get(..9) {
        Some(b"HTTP/1.1 ") => Version::Http11,
        Some(b"HTTP/1.0 ") => Version::Http10,
        _ => return Err(ParseError::Malformed),
    };
    let code = line.get(9..12).ok_or(ParseError::Malformed)?;
    if !code.iter().all(u8::is_ascii_digit) || !matches!(line.get(12), None | Some(b' ')) {
        return Err(ParseError::Malformed);
    }
    let code = code.iter().fold(0u16, |n, &d| n * 10 + u16::from(d - b'0'));
    let status = StatusCode::from_u16(code)
        .filter(|_| (100..600).contains(&code))
        .ok_or(ParseError::Malformed)?;
    if !line.iter().skip(12).copied().all(is_value_byte) {
        return Err(ParseError::Malformed);
    }

    let mut pos = line_end + 2;
    let mut content_length = None;
    let mut chunked = false;
    let mut close = false;
    let mut keep_alive_token = false;
    loop {
        let end = find_crlf(buf, pos).ok_or(ParseError::Malformed)?;
        if end == pos {
            break;
        }
        let line = buf.get(pos..end).ok_or(ParseError::Malformed)?;
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(ParseError::Malformed)?;
        let (name, rest) = line.split_at(colon);
        if name.is_empty() || !name.iter().copied().all(is_token_byte) {
            return Err(ParseError::Malformed);
        }
        let raw = rest.get(1..).unwrap_or(&[]);
        if !raw.iter().copied().all(is_value_byte) {
            return Err(ParseError::Malformed);
        }
        let value = raw.trim_ascii();
        if name.eq_ignore_ascii_case(b"content-length") {
            let n = parse_content_length(value)?;
            if content_length.is_some_and(|previous| previous != n) {
                return Err(ParseError::Malformed);
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            // Codings other than chunked would have to be undone here;
            // none are asked for, so a server has no reason to use them.
            if chunked || !value.eq_ignore_ascii_case(b"chunked") {
                return Err(ParseError::UnsupportedTransferEncoding);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&b| b == b',') {
                let token = token.trim_ascii();
                close |= token.eq_ignore_ascii_case(b"close");
                keep_alive_token |= token.eq_ignore_ascii_case(b"keep-alive");
            }
        }
        // Names are tokens, so ASCII; values may hold other bytes, which
        // are kept only if they are UTF-8.
        if let (Ok(name), Ok(value)) = (std::str::from_utf8(name), std::str::from_utf8(value)) {
            header(name, value);
        }
        pos = end + 2;
    }

    let bodyless = head_request || status.is_bodyless();
    let framing = match (chunked, content_length) {
        _ if bodyless => ResponseFraming::None,
        // Both at once is how responses are smuggled.
        (true, Some(_)) => return Err(ParseError::Malformed),
        (true, None) => ResponseFraming::Chunked,
        (false, Some(0)) => ResponseFraming::None,
        (false, Some(n)) => ResponseFraming::Length(n),
        (false, None) => ResponseFraming::UntilClose,
    };
    let keep_alive = framing != ResponseFraming::UntilClose
        && match version {
            Version::Http10 => keep_alive_token && !close,
            _ => !close,
        };
    Ok(Some(ResponseHead {
        status,
        version,
        head_len,
        framing,
        keep_alive,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let url = Url::parse("https://example.com/a/b?c=d#frag").unwrap();
        assert_eq!(
            url,
            Url {
                secure: true,
                host: "example.com",
                port: 443,
                target: "/a/b?c=d"
            }
        );
        assert_eq!(url.authority(), "example.com");
        let url = Url::parse("HTTP://127.0.0.1:8080").unwrap();
        assert_eq!(
            (url.secure, url.host, url.port, url.target),
            (false, "127.0.0.1", 8080, "/")
        );
        assert_eq!(url.authority(), "127.0.0.1:8080");
        let url = Url::parse("http://[::1]:9000/x").unwrap();
        assert_eq!((url.host, url.port, url.target), ("::1", 9000, "/x"));
        assert_eq!(url.authority(), "[::1]:9000");
        assert_eq!(Url::parse("http://h:/").unwrap().port, 80);
        for bad in [
            "",
            "ftp://example.com/",
            "example.com/path",
            "http://",
            "http:///path",
            "http://user:pw@example.com/",
            "http://example.com:99999/",
            "http://example.com:8o/",
            "http://exa mple.com/",
            "http://example.com/a b",
            "http://example.com/\r\nx",
            "http://[::1/",
            "http://[zz]/",
            "http://example.com?query",
        ] {
            assert_eq!(Url::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn request_heads() {
        let mut headers = HeaderList::new();
        headers.insert("accept", "*/*").unwrap();
        headers.insert("Content-Length", "99").unwrap();
        headers.insert("Host", "evil").unwrap();
        let mut out = Vec::new();
        encode_request_head(
            &mut out,
            Method::Post,
            "/x?y",
            "example.com:81",
            &headers,
            5,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "POST /x?y HTTP/1.1\r\nhost: example.com:81\r\ncontent-length: 5\r\naccept: */*\r\n\r\n"
        );
        let mut out = Vec::new();
        encode_request_head(&mut out, Method::Get, "/", "h", &HeaderList::new(), 0);
        assert_eq!(out, b"GET / HTTP/1.1\r\nhost: h\r\n\r\n");
    }

    type Parsed = Option<(ResponseHead, Vec<(String, String)>)>;

    fn parse(wire: &str, head_request: bool) -> Result<Parsed, ParseError> {
        let mut headers = Vec::new();
        let head = parse_response_head(wire.as_bytes(), 8192, head_request, |n, v| {
            headers.push((n.to_owned(), v.to_owned()));
        })?;
        Ok(head.map(|head| (head, headers)))
    }

    #[test]
    fn response_heads() {
        let wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A:  spaced  \r\n\r\nhello";
        let (head, headers) = parse(wire, false).unwrap().unwrap();
        assert_eq!(head.status, StatusCode::OK);
        assert_eq!(head.framing, ResponseFraming::Length(5));
        assert_eq!(head.head_len, wire.len() - 5);
        assert!(head.keep_alive);
        assert_eq!(headers[1], ("X-A".to_owned(), "spaced".to_owned()));
        for cut in 0..wire.len() - 5 {
            assert_eq!(
                parse(&wire[..cut], false).map(|h| h.is_none()),
                Ok(true),
                "cut {cut}"
            );
        }

        let framing = |wire: &str, head: bool| parse(wire, head).unwrap().unwrap().0.framing;
        assert_eq!(
            framing(
                "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
                false
            ),
            ResponseFraming::Chunked
        );
        assert_eq!(
            framing("HTTP/1.1 200 OK\r\n\r\n", false),
            ResponseFraming::UntilClose
        );
        assert_eq!(
            framing("HTTP/1.1 204 No Content\r\n\r\n", false),
            ResponseFraming::None
        );
        assert_eq!(
            framing("HTTP/1.1 304 \r\ncontent-length: 9\r\n\r\n", false),
            ResponseFraming::None
        );
        assert_eq!(
            framing("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n", true),
            ResponseFraming::None
        );
        assert_eq!(
            framing("HTTP/1.1 100 Continue\r\n\r\n", false),
            ResponseFraming::None
        );
        // A reason phrase may be missing altogether.
        assert_eq!(
            framing("HTTP/1.1 200\r\ncontent-length: 0\r\n\r\n", false),
            ResponseFraming::None
        );

        let keep = |wire: &str| parse(wire, false).unwrap().unwrap().0.keep_alive;
        assert!(!keep(
            "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n"
        ));
        assert!(!keep("HTTP/1.0 200 OK\r\ncontent-length: 0\r\n\r\n"));
        assert!(keep(
            "HTTP/1.0 200 OK\r\nconnection: keep-alive\r\ncontent-length: 0\r\n\r\n"
        ));
        assert!(!keep("HTTP/1.1 200 OK\r\n\r\n"));
    }

    #[test]
    fn bad_response_heads() {
        for bad in [
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 099 Low\r\n\r\n",
            "HTTP/1.1 600 High\r\n\r\n",
            "HTTP/1.1 200 OK\r\nbad header\r\n\r\n",
            "HTTP/1.1 200 OK\r\n folded: no\r\n\r\n",
            "HTTP/1.1 200 OK\r\ncontent-length: 1\r\ncontent-length: 2\r\n\r\n",
            "HTTP/1.1 200 OK\r\ncontent-length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\ncontent-length: 1\r\ntransfer-encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nx: a\x01b\r\n\r\n",
        ] {
            assert!(parse(bad, false).is_err(), "{bad:?}");
        }
        let huge = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "y".repeat(9000));
        assert_eq!(parse(&huge, false), Err(ParseError::HeadTooLarge));
    }
}
