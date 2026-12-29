//! A request head as HTTP/2 and HTTP/3 deliver it: a list of fields with
//! pseudo-headers, validated the same way for both (RFC 9113, section 8;
//! RFC 9114, section 4).

use kinetio_http_core::{is_token_byte, is_value_byte, HeaderIndex, Headers, Method, StatusCode};

/// What a field is counted as costing, beyond its bytes (RFC 7541,
/// section 4.1; RFC 9204, section 3.2.1).
pub const ENTRY_OVERHEAD: usize = 32;

/// A complete request, owned so it can outlive the frames it arrived in.
/// Give it back with [`Connection::recycle`](crate::h2::Connection::recycle)
/// to reuse its buffers.
#[derive(Debug, Default)]
pub struct RequestBuf {
    pub(crate) stream: u32,
    pub(crate) method: Option<Method>,
    pub(crate) target: (u32, u32),
    pub(crate) head: Vec<u8>,
    index: Vec<HeaderIndex>,
    pub(crate) body: Vec<u8>,
}

impl RequestBuf {
    /// The HTTP/2 stream the request arrived on; pass it to
    /// [`Connection::respond`](crate::h2::Connection::respond).
    #[must_use]
    pub fn stream(&self) -> u32 {
        self.stream
    }

    /// The request method.
    #[must_use]
    pub fn method(&self) -> Method {
        self.method.unwrap_or(Method::Get)
    }

    /// The `:path` pseudo-header: path and optional query.
    #[must_use]
    pub fn target(&self) -> &str {
        self.head
            .get(self.target.0 as usize..self.target.1 as usize)
            .and_then(|t| std::str::from_utf8(t).ok())
            .unwrap_or("/")
    }

    /// The headers. `:authority` appears as `host`, and split `cookie`
    /// fields are joined into one.
    #[must_use]
    pub fn headers(&self) -> Headers<'_> {
        Headers::new(&self.head, &self.index)
    }

    /// The whole request body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body, to fill in.
    pub fn body_mut(&mut self) -> &mut Vec<u8> {
        &mut self.body
    }

    /// Empty the request, keeping its buffers.
    pub fn clear(&mut self) {
        self.stream = 0;
        self.method = None;
        self.target = (0, 0);
        self.head.clear();
        self.index.clear();
        self.body.clear();
    }

    /// Whether its buffers are worth keeping for another request. After a
    /// large body they are not.
    #[must_use]
    pub fn is_reusable(&self) -> bool {
        self.body.capacity() <= 256 * 1024
    }

    fn push_header(&mut self, name: &[u8], value: &[u8]) {
        let name_start = self.head.len() as u32;
        self.head.extend_from_slice(name);
        let value_start = self.head.len() as u32;
        self.head.extend_from_slice(value);
        self.index.push(HeaderIndex::new(
            (name_start, value_start),
            (value_start, self.head.len() as u32),
        ));
    }
}

/// How a request's header block turned out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A valid request.
    Accept {
        /// The declared `content-length`, if any.
        content_length: Option<u64>,
        /// Whether the client waits for `100 Continue`.
        expect_continue: bool,
    },
    /// Malformed (RFC 9113, section 8.1.1; RFC 9114, section 4.1.2):
    /// reset the stream.
    Malformed,
    /// Well-formed but refused with this status.
    Reject(StatusCode),
}

fn parse_u64(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

/// Builds a [`RequestBuf`] from decoded fields, validating them. Feed
/// every field of the section to [`field`](Self::field), in order, then
/// call [`finish`](Self::finish).
#[derive(Debug)]
pub struct FieldParser<'a> {
    req: &'a mut RequestBuf,
    cookie: &'a mut Vec<u8>,
    max_header_list: usize,
    malformed: bool,
    too_large: bool,
    size: usize,
    seen_regular: bool,
    method_seen: bool,
    scheme_seen: bool,
    path_seen: bool,
    authority_seen: bool,
    content_length: Option<u64>,
    expect_continue: bool,
}

impl<'a> FieldParser<'a> {
    /// A parser that fills `req`, which should be empty. `cookie` is
    /// scratch space; fields larger in total than `max_header_list` are
    /// refused.
    pub fn new(
        req: &'a mut RequestBuf,
        cookie: &'a mut Vec<u8>,
        max_header_list: usize,
    ) -> FieldParser<'a> {
        cookie.clear();
        FieldParser {
            req,
            cookie,
            max_header_list,
            malformed: false,
            too_large: false,
            size: 0,
            seen_regular: false,
            method_seen: false,
            scheme_seen: false,
            path_seen: false,
            authority_seen: false,
            content_length: None,
            expect_continue: false,
        }
    }

    /// Take the next field.
    pub fn field(&mut self, name: &[u8], value: &[u8]) {
        self.size = self
            .size
            .saturating_add(name.len() + value.len() + ENTRY_OVERHEAD);
        if self.size > self.max_header_list {
            self.too_large = true;
        }
        if self.too_large || self.malformed {
            return;
        }
        if !value.iter().all(|&b| is_value_byte(b))
            || matches!(value.first(), Some(b' ' | b'\t'))
            || matches!(value.last(), Some(b' ' | b'\t'))
        {
            self.malformed = true;
            return;
        }
        if name.first() == Some(&b':') {
            let seen = match name {
                b":method" => &mut self.method_seen,
                b":scheme" => &mut self.scheme_seen,
                b":path" => &mut self.path_seen,
                b":authority" => &mut self.authority_seen,
                _ => {
                    self.malformed = true;
                    return;
                }
            };
            if *seen || self.seen_regular {
                self.malformed = true;
                return;
            }
            *seen = true;
            match name {
                b":method" => self.req.method = Method::from_bytes(value),
                b":path" => {
                    let valid = (value.first() == Some(&b'/') || value == b"*")
                        && value.iter().all(|b| (0x21..=0x7e).contains(b));
                    if !valid {
                        self.malformed = true;
                        return;
                    }
                    let start = self.req.head.len() as u32;
                    self.req.head.extend_from_slice(value);
                    self.req.target = (start, self.req.head.len() as u32);
                }
                b":authority" => self.req.push_header(b"host", value),
                _ => self.malformed |= value.is_empty(),
            }
            return;
        }
        self.seen_regular = true;
        let valid_name = !name.is_empty()
            && name
                .iter()
                .all(|&b| is_token_byte(b) && !b.is_ascii_uppercase());
        if !valid_name {
            self.malformed = true;
            return;
        }
        match name {
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
            | b"upgrade" => self.malformed = true,
            b"te" if value != b"trailers" => self.malformed = true,
            // `:authority` already became the host header.
            b"host" if self.authority_seen => {}
            b"cookie" => {
                if !self.cookie.is_empty() {
                    self.cookie.extend_from_slice(b"; ");
                }
                self.cookie.extend_from_slice(value);
            }
            b"content-length" => match (parse_u64(value), self.content_length) {
                (Some(n), None) => {
                    self.content_length = Some(n);
                    self.req.push_header(name, value);
                }
                (Some(n), Some(previous)) if n == previous => {}
                _ => self.malformed = true,
            },
            _ => {
                self.expect_continue |=
                    name == b"expect" && value.eq_ignore_ascii_case(b"100-continue");
                self.req.push_header(name, value);
            }
        }
    }

    /// The verdict on the whole section.
    #[must_use]
    pub fn finish(self) -> Parsed {
        if !self.cookie.is_empty() && !self.too_large {
            self.req.push_header(b"cookie", self.cookie);
        }
        if self.too_large {
            return Parsed::Reject(StatusCode::HEADER_FIELDS_TOO_LARGE);
        }
        if self.malformed || !self.method_seen {
            return Parsed::Malformed;
        }
        // Unknown methods, and CONNECT (which has its own pseudo-header rules
        // and would need tunnelling), are refused.
        if matches!(self.req.method, None | Some(Method::Connect)) {
            return Parsed::Reject(StatusCode::NOT_IMPLEMENTED);
        }
        if !self.scheme_seen || !self.path_seen {
            return Parsed::Malformed;
        }
        Parsed::Accept {
            content_length: self.content_length,
            expect_continue: self.expect_continue,
        }
    }
}
