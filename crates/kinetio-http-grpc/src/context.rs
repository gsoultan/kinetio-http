//! What a handler sees of its call besides the messages: the request's
//! metadata, and response headers and trailers it adds.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use kinetio_http_core::{HeaderList, Headers, Request};

use crate::Status;

/// The response headers and trailers handlers add to one call.
#[derive(Debug, Default)]
pub(crate) struct ResponseMetadata {
    headers: RefCell<HeaderList>,
    trailers: RefCell<HeaderList>,
    /// Whether the response head has gone out, so headers are too late.
    sent: Cell<bool>,
}

impl ResponseMetadata {
    pub(crate) fn new() -> ResponseMetadata {
        ResponseMetadata::default()
    }

    /// Mark the head as sent and append the headers to `head`.
    pub(crate) fn send_headers(&self, head: &mut HeaderList) {
        self.sent.set(true);
        append(head, &self.headers.borrow(), "");
    }

    /// Append the trailers to `list`, each name after `prefix`.
    pub(crate) fn append_trailers(&self, list: &mut HeaderList, prefix: &str) {
        append(list, &self.trailers.borrow(), prefix);
    }

    pub(crate) fn has_trailers(&self) -> bool {
        !self.trailers.borrow().is_empty()
    }

    /// The names a browser page may read, after `base`: the headers, and
    /// the trailers after `trailer_prefix` if they travel as headers.
    pub(crate) fn expose(
        &self,
        base: &'static str,
        trailer_prefix: Option<&str>,
    ) -> Cow<'static, str> {
        let headers = self.headers.borrow();
        let trailers = self.trailers.borrow();
        if headers.is_empty() && (trailer_prefix.is_none() || trailers.is_empty()) {
            return Cow::Borrowed(base);
        }
        let mut list = String::from(base);
        for (name, _) in headers.iter() {
            list.push_str(", ");
            list.push_str(name);
        }
        if let Some(prefix) = trailer_prefix {
            for (name, _) in trailers.iter() {
                list.push_str(", ");
                list.push_str(prefix);
                list.push_str(name);
            }
        }
        Cow::Owned(list)
    }

    /// Append the trailers as Connect's end-of-stream `metadata` object:
    /// each name once, with all its values.
    pub(crate) fn trailers_json(&self, out: &mut Vec<u8>) {
        let trailers = self.trailers.borrow();
        out.push(b'{');
        let mut first = true;
        for (i, (name, _)) in trailers.iter().enumerate() {
            if trailers.iter().take(i).any(|(earlier, _)| earlier == name) {
                continue;
            }
            if !first {
                out.push(b',');
            }
            first = false;
            kinetio_http_protobuf::json::write_str(out, name);
            out.extend_from_slice(b":[");
            for (j, value) in trailers
                .iter()
                .filter(|(other, _)| *other == name)
                .map(|(_, value)| value)
                .enumerate()
            {
                if j > 0 {
                    out.push(b',');
                }
                kinetio_http_protobuf::json::write_str(out, value);
            }
            out.push(b']');
        }
        out.push(b'}');
    }
}

fn append(to: &mut HeaderList, from: &HeaderList, prefix: &str) {
    for (name, value) in from.iter() {
        let name = if prefix.is_empty() {
            Cow::Owned(name.to_owned())
        } else {
            Cow::Owned(format!("{prefix}{name}"))
        };
        // Both were checked when they were added.
        let _ = to.insert(name, value.to_owned());
    }
}

/// Header names the protocols themselves use, which handlers may not add.
fn reserved(name: &str) -> bool {
    const PREFIXES: [&str; 4] = ["grpc-", "connect-", "access-control-", "trailer-"];
    const NAMES: [&str; 10] = [
        "content-type",
        "content-length",
        "content-encoding",
        "accept-encoding",
        "transfer-encoding",
        "te",
        "trailer",
        "connection",
        "keep-alive",
        "upgrade",
    ];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix)) || NAMES.contains(&name)
}

/// Check a name and value a handler adds, lowercasing the name, since
/// HTTP/2 requires it.
fn checked(
    name: Cow<'static, str>,
    value: Cow<'static, str>,
    list: &mut HeaderList,
) -> Result<(), Status> {
    let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        name
    };
    if reserved(&name) {
        return Err(Status::internal(format!(
            "the response metadata {name} is reserved for the protocol"
        )));
    }
    list.insert(name, value)
        .map_err(|_| Status::internal("invalid response metadata name or value"))
}

/// One call's context, handed to each method of a generated service:
/// the request's metadata, and response headers and trailers to add. It
/// dereferences to the HTTP [`Request`] (without its body).
///
/// Headers go out with the first response message, so they can be added
/// until then; trailers go out when the call ends, whether it succeeds or
/// fails. Over gRPC and gRPC-Web they are metadata as gRPC defines it;
/// over Connect, headers are HTTP headers and trailers are HTTP headers
/// named `trailer-…` (unary) or the end-of-stream `metadata` (streams).
/// Names are lowercased; those the protocols use themselves (`grpc-…`,
/// `connect-…`, `content-type` and the like) are refused. Binary values
/// go under names ending in `-bin`, in base64 the handler writes.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    request: Request<'a>,
    response: &'a ResponseMetadata,
}

impl std::fmt::Debug for Context<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("path", &self.request.path())
            .finish_non_exhaustive()
    }
}

impl<'a> Context<'a> {
    pub(crate) fn new(request: Request<'a>, response: &'a ResponseMetadata) -> Context<'a> {
        Context { request, response }
    }

    /// The underlying HTTP request (without its body).
    #[must_use]
    pub fn request(&self) -> Request<'a> {
        self.request
    }

    /// The call's metadata: the request headers.
    #[must_use]
    pub fn metadata(&self) -> Headers<'a> {
        self.request.headers()
    }

    /// Add a response header.
    ///
    /// # Errors
    /// If the name is reserved or malformed, the value malformed, or the
    /// response head has already gone out with a message.
    pub fn add_header(
        &self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> Result<(), Status> {
        if self.response.sent.get() {
            return Err(Status::internal(
                "response headers cannot be added after the first message",
            ));
        }
        checked(
            name.into(),
            value.into(),
            &mut self.response.headers.borrow_mut(),
        )
    }

    /// Add a response trailer.
    ///
    /// # Errors
    /// If the name is reserved or malformed, or the value malformed.
    pub fn add_trailer(
        &self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> Result<(), Status> {
        checked(
            name.into(),
            value.into(),
            &mut self.response.trailers.borrow_mut(),
        )
    }
}

impl<'a> std::ops::Deref for Context<'a> {
    type Target = Request<'a>;

    fn deref(&self) -> &Request<'a> {
        &self.request
    }
}
