use std::borrow::Cow;
use std::cell::RefCell;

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

impl Body {
    /// Give the body's memory, if it owns any, back to [`pool`](crate::pool)
    /// once it has been sent.
    pub fn recycle(self) {
        if let Body::Owned(bytes) = self {
            if bytes.capacity() >= crate::pool::MIN_CAPACITY {
                crate::pool::give(bytes);
            }
        }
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

/// Header lists kept per thread, and the largest worth keeping.
const KEEP_LISTS: usize = 256;
const KEEP_LIST_CAPACITY: usize = 64;
/// The room in the strings that [`HeaderList::insert_fmt`] formats into.
/// Those are the ones worth keeping: others were made elsewhere.
const VALUE_CAPACITY: usize = 128;

thread_local! {
    /// The storage of dropped header lists, for the next ones.
    static LISTS: RefCell<Vec<Vec<Pair>>> = const { RefCell::new(Vec::new()) };
    /// Dropped header values, for the next ones that are formatted.
    static VALUES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Response headers. Their storage is reused from a per-thread pool, so
/// after warmup a response allocates nothing for its headers, and moving a
/// response from the handler to the connection copies a few words.
#[derive(Debug)]
pub struct HeaderList {
    pairs: Vec<Pair>,
}

impl HeaderList {
    /// Headers a new list has room for.
    pub const INLINE: usize = 6;

    /// No headers.
    #[must_use]
    pub const fn new() -> HeaderList {
        HeaderList { pairs: Vec::new() }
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
        self.push((name, value));
        Ok(())
    }

    /// Append a header whose value is made up as it is sent, such as
    /// `format_args!("bytes {start}-{end}/{size}")`. Unlike a `String`
    /// given to [`HeaderList::insert`], it is formatted into memory that
    /// is used again, so after warmup this does not allocate for a value
    /// of up to 128 bytes.
    ///
    /// # Errors
    /// As [`HeaderList::insert`].
    pub fn insert_fmt(
        &mut self,
        name: &'static str,
        value: std::fmt::Arguments<'_>,
    ) -> Result<(), InvalidHeader> {
        let mut text = VALUES
            .try_with(|values| values.try_borrow_mut().ok().and_then(|mut v| v.pop()))
            .ok()
            .flatten()
            .unwrap_or_else(|| String::with_capacity(VALUE_CAPACITY));
        std::fmt::Write::write_fmt(&mut text, value).map_err(|_| InvalidHeader)?;
        self.insert(name, text)
    }

    fn push(&mut self, pair: Pair) {
        if self.pairs.capacity() == 0 {
            self.pairs = LISTS
                .try_with(|lists| lists.try_borrow_mut().ok().and_then(|mut l| l.pop()))
                .ok()
                .flatten()
                .unwrap_or_else(|| Vec::with_capacity(HeaderList::INLINE));
        }
        self.pairs.push(pair);
    }

    /// Move every header of `other` to the end of this list.
    pub fn append(&mut self, mut other: HeaderList) {
        if self.pairs.capacity() == 0 {
            std::mem::swap(&mut self.pairs, &mut other.pairs);
            return;
        }
        self.pairs.append(&mut other.pairs);
    }

    /// Number of headers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Whether there are no headers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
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
        self.pairs.iter().map(|(n, v)| (n.as_ref(), v.as_ref()))
    }
}

impl Clone for HeaderList {
    fn clone(&self) -> HeaderList {
        let mut list = HeaderList::new();
        for pair in &self.pairs {
            list.push(pair.clone());
        }
        list
    }
}

impl Drop for HeaderList {
    fn drop(&mut self) {
        if self.pairs.capacity() == 0 || self.pairs.capacity() > KEEP_LIST_CAPACITY {
            return;
        }
        let mut pairs = std::mem::take(&mut self.pairs);
        for (_, value) in pairs.drain(..) {
            if let Cow::Owned(mut value) = value {
                if value.capacity() == VALUE_CAPACITY {
                    value.clear();
                    let _ = VALUES.try_with(|values| {
                        if let Ok(mut values) = values.try_borrow_mut() {
                            if values.len() < KEEP_LISTS {
                                values.push(value);
                            }
                        }
                    });
                }
            }
        }
        let _ = LISTS.try_with(|lists| {
            if let Ok(mut lists) = lists.try_borrow_mut() {
                if lists.len() < KEEP_LISTS {
                    lists.push(pairs);
                }
            }
        });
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
        Response::with_type("text/plain; charset=utf-8", body.into())
    }

    /// `200 OK` with a `text/plain` body formatted into a reused buffer,
    /// so that, unlike returning `format!(..)`, it allocates nothing after
    /// warmup.
    ///
    /// ```
    /// use kinetio_http_core::Response;
    ///
    /// let name = "ada";
    /// let response = Response::text_fmt(format_args!("Hello, {name}!"));
    /// assert_eq!(response.body_ref().as_bytes(), b"Hello, ada!");
    /// ```
    pub fn text_fmt(args: std::fmt::Arguments<'_>) -> Response {
        let mut body = crate::pool::take();
        body.reserve(crate::pool::MIN_CAPACITY);
        // Writing to a `Vec` fails only if a `Display` inside `args` does.
        if std::io::Write::write_fmt(&mut body, args).is_err() {
            return Response::new(StatusCode::INTERNAL_SERVER_ERROR);
        }
        Response::text(body)
    }

    /// `content_type` must be a valid header value.
    fn with_type(content_type: &'static str, body: Body) -> Response {
        let mut headers = HeaderList::new();
        headers.push((Cow::Borrowed("content-type"), Cow::Borrowed(content_type)));
        Response {
            status: StatusCode::OK,
            headers,
            body,
        }
    }

    /// `200 OK` with an `application/json` body. The bytes are sent as
    /// given; they are not checked to be JSON.
    pub fn json(body: impl Into<Body>) -> Response {
        Response::with_type("application/json", body.into())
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
    fn headers_keep_their_order_and_reuse_storage() {
        let mut r = Response::new(StatusCode::OK);
        for _ in 0..10 {
            r = r.header("x-n", "v");
        }
        assert_eq!(r.headers().len(), 10);
        assert_eq!(r.headers().iter().count(), 10);
        assert_eq!(r.headers().get("X-N"), Some("v"));
        let copy = r.clone();
        let at = r.headers.pairs.as_ptr();
        drop(r);
        assert_eq!(copy.headers().len(), 10);
        let next = Response::text("hi");
        assert_eq!(next.headers.pairs.as_ptr(), at);
        assert_eq!(next.headers().len(), 1);
    }

    #[test]
    fn formatted_values_reuse_storage() {
        let mut list = HeaderList::new();
        list.insert_fmt("content-range", format_args!("bytes {}-{}/{}", 1, 2, 3))
            .unwrap();
        assert_eq!(list.get("content-range"), Some("bytes 1-2/3"));
        let place = list.get("content-range").unwrap().as_ptr();
        drop(list);
        let mut list = HeaderList::new();
        list.insert_fmt("x", format_args!("{}", 4)).unwrap();
        assert_eq!(list.get("x"), Some("4"));
        assert_eq!(list.get("x").unwrap().as_ptr(), place);
        assert!(list.insert_fmt("x", format_args!("a\nb")).is_err());
    }

    #[test]
    fn tuples_override_status() {
        let r = (StatusCode::CREATED, "made").into_response();
        assert_eq!(r.status_code(), StatusCode::CREATED);
        assert_eq!(r.body_ref().as_bytes(), b"made");
    }
}
