use kinetio_http_core::{is_token_byte, HeaderIndex, Method, StatusCode, Version};

use super::scan::{find_byte, find_crlf, find_head_end, find_non_value, find_non_visible};

/// The most header lines one request may carry.
pub const MAX_HEADERS: usize = 64;

/// Empty lines tolerated before a request line (RFC 9112 section 2.2).
const MAX_LEADING_CRLF: usize = 4;

/// Size limits applied while parsing.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Most bytes in the request line plus headers.
    pub max_head: usize,
    /// Most bytes in a request body, after chunked decoding.
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_head: 16 * 1024,
            max_body: 1024 * 1024,
        }
    }
}

/// Why a request was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseError {
    /// The bytes are not a valid HTTP/1.x request.
    Malformed,
    /// The method is a valid token but not one kinetio-http knows.
    UnsupportedMethod,
    /// The version is not HTTP/1.0 or HTTP/1.1.
    UnsupportedVersion,
    /// A transfer coding other than `chunked` was requested.
    UnsupportedTransferEncoding,
    /// The request line and headers exceed [`Limits::max_head`].
    HeadTooLarge,
    /// More than [`MAX_HEADERS`] header lines.
    TooManyHeaders,
    /// The body exceeds [`Limits::max_body`].
    BodyTooLarge,
}

impl ParseError {
    /// The status code to answer with before closing the connection.
    #[must_use]
    pub const fn status(self) -> StatusCode {
        match self {
            ParseError::Malformed => StatusCode::BAD_REQUEST,
            ParseError::UnsupportedMethod | ParseError::UnsupportedTransferEncoding => {
                StatusCode::NOT_IMPLEMENTED
            }
            ParseError::UnsupportedVersion => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            ParseError::HeadTooLarge | ParseError::TooManyHeaders => {
                StatusCode::HEADER_FIELDS_TOO_LARGE
            }
            ParseError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ParseError::Malformed => "malformed request",
            ParseError::UnsupportedMethod => "unsupported method",
            ParseError::UnsupportedVersion => "unsupported HTTP version",
            ParseError::UnsupportedTransferEncoding => "unsupported transfer encoding",
            ParseError::HeadTooLarge => "request head too large",
            ParseError::TooManyHeaders => "too many headers",
            ParseError::BodyTooLarge => "request body too large",
        })
    }
}

impl std::error::Error for ParseError {}

/// How the request body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body.
    None,
    /// Exactly this many bytes follow the head.
    Length(usize),
    /// A chunked body follows the head; see [`super::decode_chunked`].
    Chunked,
}

/// A parsed request head. Ranges are byte offsets into the parsed buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// The request method.
    pub method: Method,
    /// Range of the origin-form target (path and query).
    pub target: (usize, usize),
    /// The HTTP version.
    pub version: Version,
    /// Number of entries written to the header index.
    pub header_count: usize,
    /// Bytes from the start of the buffer to the end of the head.
    pub head_len: usize,
    /// How the body is delimited.
    pub framing: BodyFraming,
    /// Whether the client wants the connection kept open afterwards.
    pub keep_alive: bool,
    /// Whether the client sent `Expect: 100-continue`.
    pub expect_continue: bool,
}

/// Parse a request line and headers from the start of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed. Header positions are
/// written to `index`; `buf` is not modified.
///
/// # Errors
/// If the bytes cannot be a valid request, or a limit is exceeded.
pub fn parse_head(
    buf: &[u8],
    index: &mut [HeaderIndex],
    limits: &Limits,
) -> Result<Option<Head>, ParseError> {
    let mut start = 0;
    while buf.get(start..start + 2) == Some(b"\r\n") {
        start += 2;
        if start > MAX_LEADING_CRLF * 2 {
            return Err(ParseError::Malformed);
        }
    }

    let window_end = buf.len().min(start.saturating_add(limits.max_head));
    let window = buf.get(start..window_end).unwrap_or(&[]);
    let Some(rel_end) = find_head_end(window, 0) else {
        return if window.len() >= limits.max_head {
            Err(ParseError::HeadTooLarge)
        } else {
            Ok(None)
        };
    };
    let head_len = start + rel_end + 4;

    // Request line.
    let line_end = find_crlf(buf, start).ok_or(ParseError::Malformed)?;
    let line = buf.get(start..line_end).ok_or(ParseError::Malformed)?;
    let (method, rest) = split_at_space(line)?;
    let (target, version) = split_at_space(rest)?;
    if version.contains(&b' ') {
        return Err(ParseError::Malformed);
    }

    if method.is_empty() || !method.iter().copied().all(is_token_byte) {
        return Err(ParseError::Malformed);
    }
    let method = Method::from_bytes(method).ok_or(ParseError::UnsupportedMethod)?;

    let version = match version {
        b"HTTP/1.1" => Version::Http11,
        b"HTTP/1.0" => Version::Http10,
        [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
            if major.is_ascii_digit() && minor.is_ascii_digit() =>
        {
            return Err(ParseError::UnsupportedVersion)
        }
        _ => return Err(ParseError::Malformed),
    };

    let target_start = start + method.as_str().len() + 1;
    let target = origin_form(target, target_start, method)?;

    // Header lines.
    let mut pos = line_end + 2;
    let mut count = 0;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut saw_transfer_encoding = false;
    let mut hosts = 0usize;
    let mut close = false;
    let mut keep_alive_token = false;
    let mut expect_continue = false;

    loop {
        let rest = buf.get(pos..).ok_or(ParseError::Malformed)?;
        if rest.starts_with(b"\r\n") {
            break;
        }
        // The name ends at the first byte that cannot be part of one, and
        // that must be the colon. An empty name, whitespace before the
        // colon and a folded line (leading whitespace) all fail here.
        let colon = rest
            .iter()
            .position(|&b| !TOKEN.get(usize::from(b)).copied().unwrap_or(false))
            .filter(|&at| at > 0 && rest.get(at) == Some(&b':'))
            .ok_or(ParseError::Malformed)?;
        let (name, rest) = rest.split_at(colon);
        let rest = rest.get(1..).unwrap_or(&[]);
        // Likewise the value ends at the first control character, and
        // that must be the line's CRLF.
        let len = find_non_value(rest).ok_or(ParseError::Malformed)?;
        let (raw, after) = rest.split_at(len);
        if !after.starts_with(b"\r\n") {
            return Err(ParseError::Malformed);
        }
        let end = pos + colon + 1 + len;
        let lead = raw.iter().take_while(|&&b| is_ows(b)).count();
        let trail = raw
            .iter()
            .rev()
            .take_while(|&&b| is_ows(b))
            .count()
            .min(raw.len() - lead);
        let value_start = pos + colon + 1 + lead;
        let value_end = end - trail;
        let value = buf
            .get(value_start..value_end)
            .ok_or(ParseError::Malformed)?;

        let slot = index.get_mut(count).ok_or(ParseError::TooManyHeaders)?;
        *slot = HeaderIndex::new(
            (offset(pos)?, offset(pos + colon)?),
            (offset(value_start)?, offset(value_end)?),
        );
        count += 1;
        if count > MAX_HEADERS {
            return Err(ParseError::TooManyHeaders);
        }

        if name.eq_ignore_ascii_case(b"content-length") {
            let n = parse_content_length(value)?;
            if content_length.is_some_and(|prev| prev != n) {
                return Err(ParseError::Malformed);
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if saw_transfer_encoding {
                return Err(ParseError::Malformed);
            }
            saw_transfer_encoding = true;
            if !value.eq_ignore_ascii_case(b"chunked") {
                return Err(ParseError::UnsupportedTransferEncoding);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case(b"host") {
            hosts += 1;
        } else if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&b| b == b',') {
                let token = token.trim_ascii();
                close |= token.eq_ignore_ascii_case(b"close");
                keep_alive_token |= token.eq_ignore_ascii_case(b"keep-alive");
            }
        } else if name.eq_ignore_ascii_case(b"expect") {
            expect_continue = value.eq_ignore_ascii_case(b"100-continue");
        }

        pos = end + 2;
    }

    if version == Version::Http11 && hosts != 1 {
        return Err(ParseError::Malformed);
    }
    if hosts > 1 {
        return Err(ParseError::Malformed);
    }

    let framing = match (chunked, content_length) {
        // Both headers together is the classic smuggling vector.
        (true, Some(_)) => return Err(ParseError::Malformed),
        (true, None) => {
            if version == Version::Http10 {
                return Err(ParseError::Malformed);
            }
            BodyFraming::Chunked
        }
        (false, Some(0)) | (false, None) => BodyFraming::None,
        (false, Some(n)) => {
            if n > limits.max_body {
                return Err(ParseError::BodyTooLarge);
            }
            BodyFraming::Length(n)
        }
    };

    let keep_alive = match version {
        Version::Http10 => keep_alive_token && !close,
        _ => !close,
    };

    Ok(Some(Head {
        method,
        target,
        version,
        header_count: count,
        head_len,
        framing,
        keep_alive,
        expect_continue,
    }))
}

/// [`is_token_byte`] as a table.
static TOKEN: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0u8;
    loop {
        #[allow(clippy::indexing_slicing)] // Evaluated at compile time.
        {
            table[b as usize] = is_token_byte(b);
        }
        if b == u8::MAX {
            break table;
        }
        b += 1;
    }
};

/// The parts of `line` before and after its first space.
fn split_at_space(line: &[u8]) -> Result<(&[u8], &[u8]), ParseError> {
    let at = find_byte(line, b' ').ok_or(ParseError::Malformed)?;
    let (before, after) = line.split_at(at);
    Ok((before, after.get(1..).unwrap_or(&[])))
}

const fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn offset(n: usize) -> Result<u32, ParseError> {
    u32::try_from(n).map_err(|_| ParseError::HeadTooLarge)
}

/// Validate the request target and reduce it to origin-form (`/path?query`).
/// `at` is the offset of `target` in the buffer.
fn origin_form(target: &[u8], at: usize, method: Method) -> Result<(usize, usize), ParseError> {
    if target.is_empty() || find_non_visible(target).is_some() {
        return Err(ParseError::Malformed);
    }
    let end = at + target.len();
    if target.first() == Some(&b'/') {
        return Ok((at, end));
    }
    if target == b"*" && method == Method::Options {
        return Ok((at, end));
    }
    // absolute-form: `http://host/path`. The authority is dropped.
    let scheme_len = if target
        .get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"http://"))
    {
        7
    } else if target
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"https://"))
    {
        8
    } else {
        return Err(ParseError::Malformed);
    };
    let after = target.get(scheme_len..).ok_or(ParseError::Malformed)?;
    let slash = after
        .iter()
        .position(|&b| b == b'/')
        .ok_or(ParseError::Malformed)?;
    if slash == 0 {
        return Err(ParseError::Malformed);
    }
    Ok((at + scheme_len + slash, end))
}

pub(super) fn parse_content_length(value: &[u8]) -> Result<usize, ParseError> {
    if value.is_empty() {
        return Err(ParseError::Malformed);
    }
    let mut n: usize = 0;
    for &b in value {
        if !b.is_ascii_digit() {
            return Err(ParseError::Malformed);
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(b - b'0')))
            .ok_or(ParseError::BodyTooLarge)?;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kinetio_http_core::Headers;

    fn parse(input: &[u8]) -> Result<Option<Head>, ParseError> {
        let mut index = [HeaderIndex::default(); MAX_HEADERS];
        parse_head(input, &mut index, &Limits::default())
    }

    fn err(input: &[u8]) -> ParseError {
        parse(input).unwrap_err()
    }

    #[test]
    fn simple_get() {
        let input =
            b"GET /users/7?full=1 HTTP/1.1\r\nHost: example.com\r\nAccept:  */* \r\n\r\nrest";
        let mut index = [HeaderIndex::default(); MAX_HEADERS];
        let head = parse_head(input, &mut index, &Limits::default())
            .unwrap()
            .unwrap();
        assert_eq!(head.method, Method::Get);
        assert_eq!(&input[head.target.0..head.target.1], b"/users/7?full=1");
        assert_eq!(head.version, Version::Http11);
        assert_eq!(head.head_len, input.len() - 4);
        assert_eq!(head.framing, BodyFraming::None);
        assert!(head.keep_alive);
        let headers = Headers::new(input, &index[..head.header_count]);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers.get("host"), Some(&b"example.com"[..]));
        assert_eq!(headers.get("ACCEPT"), Some(&b"*/*"[..]));
    }

    #[test]
    fn partial_input_needs_more() {
        let full = b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n";
        for cut in 0..full.len() {
            assert_eq!(parse(&full[..cut]), Ok(None), "cut at {cut}");
        }
        let head = parse(full).unwrap().unwrap();
        assert_eq!(head.framing, BodyFraming::Length(3));
    }

    #[test]
    fn leading_blank_lines_are_skipped() {
        let input = b"\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let head = parse(input).unwrap().unwrap();
        assert_eq!(head.head_len, input.len());
        assert_eq!(&input[head.target.0..head.target.1], b"/");
        assert_eq!(
            err(b"\r\n\r\n\r\n\r\n\r\nGET / HTTP/1.1\r\n\r\n"),
            ParseError::Malformed
        );
    }

    #[test]
    fn absolute_form_is_reduced_to_origin_form() {
        let input = b"GET http://example.com/a/b?c HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let head = parse(input).unwrap().unwrap();
        assert_eq!(&input[head.target.0..head.target.1], b"/a/b?c");
        assert_eq!(
            err(b"GET http:///x HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET ftp://x/y HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
    }

    #[test]
    fn request_line_errors() {
        assert_eq!(
            err(b"GET  / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET / HTTP/1.1 \r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(err(b"GET /\r\nHost: x\r\n\r\n"), ParseError::Malformed);
        assert_eq!(
            err(b"G\x00T / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET /a\tb HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET /\xff HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET example.com HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET * HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        assert!(parse(b"OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap()
            .is_some());
        assert_eq!(
            err(b"BREW / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::UnsupportedMethod
        );
        assert_eq!(
            err(b"get / HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParseError::UnsupportedMethod
        );
        assert_eq!(
            err(b"GET / HTTP/2.0\r\nHost: x\r\n\r\n"),
            ParseError::UnsupportedVersion
        );
        assert_eq!(
            err(b"GET / HTTX/1.1\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
    }

    #[test]
    fn header_syntax_errors() {
        // Whitespace before the colon.
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost : x\r\n\r\n"),
            ParseError::Malformed
        );
        // Folded header line.
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost: x\r\n y\r\n\r\n"),
            ParseError::Malformed
        );
        // No colon, empty name.
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost x\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET / HTTP/1.1\r\n: x\r\nHost: x\r\n\r\n"),
            ParseError::Malformed
        );
        // Bare LF, bare CR and NUL inside a value.
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost: x\r\nA: b\nc: d\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost: x\r\nA: b\rc\r\n\r\n"),
            ParseError::Malformed
        );
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost: x\r\nA: b\x00c\r\n\r\n"),
            ParseError::Malformed
        );
        // Bare LF line endings are not accepted at all.
        assert_eq!(parse(b"GET / HTTP/1.1\nHost: x\n\n"), Ok(None));
    }

    #[test]
    fn empty_and_whitespace_values() {
        let input = b"GET / HTTP/1.1\r\nHost: x\r\nX-Empty:\r\nX-Blank:   \r\n\r\n";
        let mut index = [HeaderIndex::default(); MAX_HEADERS];
        let head = parse_head(input, &mut index, &Limits::default())
            .unwrap()
            .unwrap();
        let headers = Headers::new(input, &index[..head.header_count]);
        assert_eq!(headers.get("x-empty"), Some(&b""[..]));
        assert_eq!(headers.get("x-blank"), Some(&b""[..]));
    }

    #[test]
    fn host_rules() {
        assert_eq!(err(b"GET / HTTP/1.1\r\n\r\n"), ParseError::Malformed);
        assert_eq!(
            err(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            ParseError::Malformed
        );
        assert!(parse(b"GET / HTTP/1.0\r\n\r\n").unwrap().is_some());
    }

    #[test]
    fn smuggling_vectors_are_rejected() {
        let both = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(err(both), ParseError::Malformed);
        let differing =
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n";
        assert_eq!(err(differing), ParseError::Malformed);
        let same = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n";
        assert_eq!(
            parse(same).unwrap().unwrap().framing,
            BodyFraming::Length(4)
        );
        for bad in ["+4", "-4", "4 4", "4,4", "0x4", "", "4a"] {
            let req = format!("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {bad}\r\n\r\n");
            assert_eq!(err(req.as_bytes()), ParseError::Malformed, "{bad:?}");
        }
        let huge =
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999999999\r\n\r\n";
        assert_eq!(err(huge), ParseError::BodyTooLarge);
        let te = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        assert_eq!(err(te), ParseError::UnsupportedTransferEncoding);
        let twice = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(err(twice), ParseError::Malformed);
        let old = b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(err(old), ParseError::Malformed);
    }

    #[test]
    fn limits() {
        let limits = Limits {
            max_head: 64,
            max_body: 10,
        };
        let mut index = [HeaderIndex::default(); MAX_HEADERS];
        let long = format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "a".repeat(100));
        assert_eq!(
            parse_head(long.as_bytes(), &mut index, &limits),
            Err(ParseError::HeadTooLarge)
        );
        // Still incomplete, but already at the limit.
        assert_eq!(
            parse_head(&long.as_bytes()[..64], &mut index, &limits),
            Err(ParseError::HeadTooLarge)
        );
        assert_eq!(
            parse_head(&long.as_bytes()[..63], &mut index, &limits),
            Ok(None)
        );
        let body = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\n";
        assert_eq!(
            parse_head(body, &mut index, &limits),
            Err(ParseError::BodyTooLarge)
        );

        let mut many = String::from("GET / HTTP/1.1\r\nHost: x\r\n");
        for i in 0..MAX_HEADERS {
            many.push_str(&format!("x-{i}: v\r\n"));
        }
        many.push_str("\r\n");
        assert_eq!(err(many.as_bytes()), ParseError::TooManyHeaders);
    }

    #[test]
    fn keep_alive_rules() {
        let ka = |s: &[u8]| parse(s).unwrap().unwrap().keep_alive;
        assert!(ka(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        assert!(!ka(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        ));
        assert!(!ka(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: foo, Close\r\n\r\n"
        ));
        assert!(!ka(b"GET / HTTP/1.0\r\n\r\n"));
        assert!(ka(b"GET / HTTP/1.0\r\nConnection: Keep-Alive\r\n\r\n"));
    }

    #[test]
    fn expect_continue() {
        let head = parse(
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\n",
        )
        .unwrap()
        .unwrap();
        assert!(head.expect_continue);
    }
}
