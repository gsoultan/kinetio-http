use std::borrow::Cow;
use std::net::SocketAddr;

use crate::{Headers, Method, TlsInfo, Version};

/// Path parameters captured by a router, such as `id` in `/users/{id}`.
///
/// Holds up to [`Params::CAPACITY`] pairs inline, so matching a route
/// allocates nothing.
#[derive(Clone, Copy, Debug)]
pub struct Params<'a> {
    items: [(&'a str, &'a str); Params::CAPACITY],
    len: usize,
}

impl<'a> Params<'a> {
    /// The most parameters one route can capture.
    pub const CAPACITY: usize = 8;

    /// No parameters.
    #[must_use]
    pub const fn new() -> Params<'a> {
        Params {
            items: [("", ""); Params::CAPACITY],
            len: 0,
        }
    }

    /// Add a pair. Returns `false`, changing nothing, if full.
    pub fn push(&mut self, name: &'a str, value: &'a str) -> bool {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = (name, value);
                self.len += 1;
                true
            }
            None => false,
        }
    }

    /// Keep only the first `len` pairs.
    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    /// Number of pairs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no pairs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The value captured for `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a str> {
        self.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
    }

    /// Iterate over `(name, value)` pairs in pattern order.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.items.iter().take(self.len).copied()
    }
}

impl Default for Params<'_> {
    fn default() -> Self {
        Params::new()
    }
}

/// A request: a borrowed view into the connection's read buffer.
///
/// The body is fully received before the request is handed to a service.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    method: Method,
    target: &'a str,
    version: Version,
    headers: Headers<'a>,
    body: &'a [u8],
    params: Params<'a>,
    peer: Option<SocketAddr>,
    tls: Option<&'a TlsInfo>,
}

impl<'a> Request<'a> {
    /// Build a request from parsed parts. `target` is the origin-form
    /// request target: the path, optionally followed by `?query`.
    #[must_use]
    pub const fn new(
        method: Method,
        target: &'a str,
        version: Version,
        headers: Headers<'a>,
        body: &'a [u8],
    ) -> Request<'a> {
        Request {
            method,
            target,
            version,
            headers,
            body,
            params: Params::new(),
            peer: None,
            tls: None,
        }
    }

    /// Set the path parameters (used by routers).
    #[must_use]
    pub const fn with_params(mut self, params: Params<'a>) -> Request<'a> {
        self.params = params;
        self
    }

    /// Set the remote address (used by servers).
    #[must_use]
    pub const fn with_peer(mut self, peer: Option<SocketAddr>) -> Request<'a> {
        self.peer = peer;
        self
    }

    /// Set what is known of the TLS connection (used by servers).
    #[must_use]
    pub const fn with_tls(mut self, tls: Option<&'a TlsInfo>) -> Request<'a> {
        self.tls = tls;
        self
    }

    /// The request method.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// The path with the query string, exactly as sent.
    #[must_use]
    pub const fn target(&self) -> &'a str {
        self.target
    }

    /// The path, without the query string. Not percent-decoded.
    #[must_use]
    pub fn path(&self) -> &'a str {
        match self.target.split_once('?') {
            Some((path, _)) => path,
            None => self.target,
        }
    }

    /// The query string after `?`, if any. Not percent-decoded.
    #[must_use]
    pub fn query(&self) -> Option<&'a str> {
        self.target.split_once('?').map(|(_, q)| q)
    }

    /// The first query parameter named `name`, percent-decoded (`+` is a
    /// space). `None` if absent or not decodable.
    #[must_use]
    pub fn query_param(&self, name: &str) -> Option<Cow<'a, str>> {
        crate::uri::query_pairs(self.query()?)
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    /// The path parameter `name`, percent-decoded. `None` if absent or not
    /// decodable.
    #[must_use]
    pub fn param_decoded(&self, name: &str) -> Option<Cow<'a, str>> {
        crate::uri::percent_decode(self.params.get(name)?, false)
    }

    /// The HTTP version.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// All headers.
    #[must_use]
    pub const fn headers(&self) -> Headers<'a> {
        self.headers
    }

    /// The first value of header `name` (case-insensitive) as text.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a str> {
        self.headers.get_str(name)
    }

    /// The request body; empty if none was sent.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        self.body
    }

    /// All path parameters.
    #[must_use]
    pub const fn params(&self) -> Params<'a> {
        self.params
    }

    /// The path parameter `name`, such as `id` for `/users/{id}`.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&'a str> {
        self.params.get(name)
    }

    /// The remote address, when known.
    #[must_use]
    pub const fn peer(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// What is known of the TLS connection the request came over: the host
    /// name asked for and the client's certificate. `None` without TLS.
    #[must_use]
    pub const fn tls(&self) -> Option<&'a TlsInfo> {
        self.tls
    }
}
