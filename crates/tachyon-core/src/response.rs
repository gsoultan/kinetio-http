use std::borrow::Cow;

use crate::{is_token_byte, is_value_byte, StatusCode};

/// A response body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    /// No body.
    #[default]
    Empty,
    /// Bytes that live for the whole program; never copied or allocated.
    Static(&'static [u8]),
    /// Bytes owned by the response.
    Owned(Vec<u8>),
}

impl Body {
    /// The body bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Body::Empty => &[],
            Body::Static(b) => b,
            Body::Owned(v) => v,
        }
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Whether the body has no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }
}

impl From<&'static str> for Body {
    fn from(s: &'static str) -> Body {
        Body::Static(s.as_bytes())
    }
}
impl From<&'static [u8]> for Body {
    fn from(b: &'static [u8]) -> Body {
        Body::Static(b)
    }
}
impl From<String> for Body {
    fn from(s: String) -> Body {
        Body::Owned(s.into_bytes())
    }
}
impl From<Vec<u8>> for Body {
    fn from(v: Vec<u8>) -> Body {
        Body::Owned(v)
    }
}

/// A header name or value was rejected because it could corrupt the
/// response (for example a value containing a line break).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidHeader;

impl std::fmt::Display for InvalidHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid header name or value")
    }
}

impl std::error::Error for InvalidHeader {}

type Pair = (Cow<'static, str>, Cow<'static, str>);

const EMPTY_PAIR: Pair = (Cow::Borrowed(""), Cow::Borrowed(""));

/// Response headers. The first [`HeaderList::INLINE`] live inside the
/// response, so typical responses allocate nothing for headers.
#[derive(Clone, Debug)]
pub struct HeaderList {
    inline: [Pair; HeaderList::INLINE],
    len: usize,
    overflow: Vec<Pair>,
}

impl HeaderList {
    /// Headers stored without allocating.
    pub const INLINE: usize = 6;

    /// No headers.
    #[must_use]
    pub const fn new() -> HeaderList {
        HeaderList {
            inline: [EMPTY_PAIR; HeaderList::INLINE],
            len: 0,
            overflow: Vec::new(),
        }
    }

    /// Append a header after validating it.
    ///
    /// # Errors
    /// If the name is not a token or the value contains control characters.
    pub fn insert(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> Result<(), InvalidHeader> {
        let (name, value) = (name.into(), value.into());
        let name_ok = !name.is_empty() && name.bytes().all(is_token_byte);
        let value_ok = value.bytes().all(is_value_byte);
        if !name_ok || !value_ok {
            return Err(InvalidHeader);
        }
        match self.inline.get_mut(self.len) {
            Some(slot) => {
                *slot = (name, value);
                self.len += 1;
            }
            None => self.overflow.push((name, value)),
        }
        Ok(())
    }

    /// Number of headers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len + self.overflow.len()
    }

    /// Whether there are no headers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The first value of header `name` (case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Iterate over `(name, value)` pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.inline
            .iter()
            .take(self.len)
            .chain(self.overflow.iter())
            .map(|(n, v)| (n.as_ref(), v.as_ref()))
    }
}

impl Default for HeaderList {
    fn default() -> Self {
        HeaderList::new()
    }
}

/// A response: status, headers and body.
///
/// `content-length`, `date` and `connection` are written by the server;
/// setting them here has no effect.
#[derive(Clone, Debug)]
#[must_use]
pub struct Response {
    status: StatusCode,
    headers: HeaderList,
    body: Body,
}

impl Response {
    /// An empty response with `status`.
    pub const fn new(status: StatusCode) -> Response {
        Response {
            status,
            headers: HeaderList::new(),
            body: Body::Empty,
        }
    }

    /// `200 OK` with a `text/plain` body.
    pub fn text(body: impl Into<Body>) -> Response {
        Response::new(StatusCode::OK)
            .header("content-type", "text/plain; charset=utf-8")
            .body(body)
    }

    /// `200 OK` with an `application/json` body. The bytes are sent as
    /// given; they are not checked to be JSON.
    pub fn json(body: impl Into<Body>) -> Response {
        Response::new(StatusCode::OK)
            .header("content-type", "application/json")
            .body(body)
    }

    /// Replace the status.
    pub fn status(mut self, status: StatusCode) -> Response {
        self.status = status;
        self
    }

    /// Replace the body.
    pub fn body(mut self, body: impl Into<Body>) -> Response {
        self.body = body.into();
        self
    }

    /// Append a header.
    ///
    /// A header that could corrupt the response (a name that is not a token,
    /// or a value with a line break or other control character) is never
    /// sent: the whole response becomes an empty `500 Internal Server Error`
    /// instead. Use [`Response::try_header`] to handle that case yourself.
    pub fn header(
        self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> Response {
        match self.try_header(name, value) {
            Ok(r) => r,
            Err(InvalidHeader) => Response::new(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }

    /// Append a header, reporting an invalid name or value.
    ///
    /// # Errors
    /// If the name is not a token or the value contains control characters.
    pub fn try_header(
        mut self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> Result<Response, InvalidHeader> {
        self.headers.insert(name, value)?;
        Ok(self)
    }

    /// The status code.
    #[must_use]
    pub const fn status_code(&self) -> StatusCode {
        self.status
    }

    /// The headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderList {
        &self.headers
    }

    /// The body.
    #[must_use]
    pub const fn body_ref(&self) -> &Body {
        &self.body
    }

    /// Split into status, headers and body.
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderList, Body) {
        (self.status, self.headers, self.body)
    }
}

/// Conversion into a [`Response`], so handlers can return plain values.
pub trait IntoResponse {
    /// Build the response.
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response {
        Response::new(self)
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response {
        Response::new(StatusCode::OK)
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Response {
        Response::text(self)
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response {
        Response::text(self)
    }
}

impl IntoResponse for Vec<u8> {
    fn into_response(self) -> Response {
        Response::new(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .body(self)
    }
}

impl<T: IntoResponse> IntoResponse for (StatusCode, T) {
    fn into_response(self) -> Response {
        self.1.into_response().status(self.0)
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    fn into_response(self) -> Response {
        match self {
            Ok(v) => v.into_response(),
            Err(e) => e.into_response(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_injection_fails_closed() {
        let r = Response::text("hi").header("x-a", "b\r\nset-cookie: evil");
        assert_eq!(r.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(r.headers().is_empty());
        assert!(r.body_ref().is_empty());
        assert!(Response::new(StatusCode::OK)
            .try_header("bad name", "v")
            .is_err());
    }

    #[test]
    fn headers_overflow_inline_storage() {
        let mut r = Response::new(StatusCode::OK);
        for _ in 0..10 {
            r = r.header("x-n", "v");
        }
        assert_eq!(r.headers().len(), 10);
        assert_eq!(r.headers().iter().count(), 10);
        assert_eq!(r.headers().get("X-N"), Some("v"));
    }

    #[test]
    fn tuples_override_status() {
        let r = (StatusCode::CREATED, "made").into_response();
        assert_eq!(r.status_code(), StatusCode::CREATED);
        assert_eq!(r.body_ref().as_bytes(), b"made");
    }
}
