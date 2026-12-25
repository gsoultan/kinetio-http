//! Request routing by path and method.

mod slot;

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;

use kinetio_http_core::{IntoResponse, Method, Params, Request, Response, StatusCode};
use kinetio_http_service::stream::{BodyReader, ResponseWriter};
use kinetio_http_service::Service;

use slot::{FutureSlot, SlotFuture};

/// A handler behind `dyn`, writing its future into a reusable slot.
trait ErasedHandler {
    fn call<'a>(&'a self, req: Request<'a>, slot: &'a mut FutureSlot) -> SlotFuture<'a>;
}

struct HandlerFn<F>(F);

impl<F, R> ErasedHandler for HandlerFn<F>
where
    F: for<'r> AsyncFn(Request<'r>) -> R,
    R: IntoResponse,
{
    fn call<'a>(&'a self, req: Request<'a>, slot: &'a mut FutureSlot) -> SlotFuture<'a> {
        slot.put(async move { (self.0)(req).await.into_response() })
    }
}

type BoxHandler = Box<dyn ErasedHandler>;

fn erase<F, R>(handler: F) -> BoxHandler
where
    F: for<'r> AsyncFn(Request<'r>) -> R + 'static,
    R: IntoResponse + 'static,
{
    Box::new(HandlerFn(handler))
}

/// A streaming handler behind `dyn`. Its future is boxed: an exchange
/// that lasts long enough to be streamed can afford one allocation.
trait ErasedStream {
    fn call<'a>(
        &'a self,
        req: Request<'a>,
        body: BodyReader,
        response: ResponseWriter,
    ) -> Pin<Box<dyn Future<Output = ()> + 'a>>;
}

struct StreamFn<F>(F);

impl<F> ErasedStream for StreamFn<F>
where
    F: for<'r> AsyncFn(Request<'r>, BodyReader, ResponseWriter),
{
    fn call<'a>(
        &'a self,
        req: Request<'a>,
        body: BodyReader,
        response: ResponseWriter,
    ) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
        Box::pin((self.0)(req, body, response))
    }
}

type BoxStream = Box<dyn ErasedStream>;

/// The handlers for one path, one per method.
///
/// Built with the functions in [`routing`] and chained:
/// `get(list).post(create)`.
#[must_use]
pub struct MethodRouter {
    handlers: [Option<BoxHandler>; Method::COUNT],
    streams: [Option<BoxStream>; Method::COUNT],
}

impl MethodRouter {
    fn new() -> MethodRouter {
        MethodRouter {
            handlers: Default::default(),
            streams: Default::default(),
        }
    }

    /// Handle `method` as a stream: `handler` reads the request body as
    /// it arrives and writes the response in pieces, for uploads and
    /// downloads too large to hold in memory, and for responses that go
    /// on for as long as the client listens.
    ///
    /// ```
    /// use kinetio_http::routing::stream;
    /// use kinetio_http::stream::{BodyReader, ResponseWriter};
    /// use kinetio_http::{Method, Request, Router};
    ///
    /// async fn count(_: Request<'_>, mut body: BodyReader, mut response: ResponseWriter) {
    ///     let (mut total, mut piece) = (0, Vec::new());
    ///     while let Ok(n @ 1..) = body.read(&mut piece).await {
    ///         total += n;
    ///         piece.clear();
    ///     }
    ///     let _ = response.write(total.to_string().as_bytes()).await;
    /// }
    ///
    /// let app = Router::new().route("/count", stream(Method::Post, count));
    /// assert!(app.error().is_none());
    /// ```
    pub fn stream<F>(mut self, method: Method, handler: F) -> MethodRouter
    where
        F: for<'r> AsyncFn(Request<'r>, BodyReader, ResponseWriter) + 'static,
    {
        if let Some(slot) = self.streams.get_mut(method.index()) {
            *slot = Some(Box::new(StreamFn(handler)));
        }
        self
    }

    /// Handle `method` with `handler`, replacing any earlier handler for it.
    pub fn on<F, R>(mut self, method: Method, handler: F) -> MethodRouter
    where
        F: for<'r> AsyncFn(Request<'r>) -> R + 'static,
        R: IntoResponse + 'static,
    {
        if let Some(slot) = self.handlers.get_mut(method.index()) {
            *slot = Some(erase(handler));
        }
        self
    }
}

macro_rules! method_fns {
    ($($(#[$doc:meta])* $name:ident => $method:ident;)*) => {
        impl MethodRouter {
            $(
                $(#[$doc])*
                pub fn $name<F, R>(self, handler: F) -> MethodRouter
                where
                    F: for<'r> AsyncFn(Request<'r>) -> R + 'static,
                    R: IntoResponse + 'static,
                {
                    self.on(Method::$method, handler)
                }
            )*
        }

        /// Functions that start a [`MethodRouter`](super::MethodRouter).
        pub mod routing {
            use super::{BodyReader, IntoResponse, Method, MethodRouter, Request, ResponseWriter};

            /// Handle `method` as a stream; see
            /// [`MethodRouter::stream`](super::MethodRouter::stream).
            pub fn stream<F>(method: Method, handler: F) -> MethodRouter
            where
                F: for<'r> AsyncFn(Request<'r>, BodyReader, ResponseWriter) + 'static,
            {
                MethodRouter::new().stream(method, handler)
            }

            $(
                $(#[$doc])*
                pub fn $name<F, R>(handler: F) -> MethodRouter
                where
                    F: for<'r> AsyncFn(Request<'r>) -> R + 'static,
                    R: IntoResponse + 'static,
                {
                    MethodRouter::new().on(Method::$method, handler)
                }
            )*
        }
    };
}

method_fns! {
    /// Handle `GET` (and `HEAD`, unless it has its own handler).
    get => Get;
    /// Handle `HEAD`.
    head => Head;
    /// Handle `POST`.
    post => Post;
    /// Handle `PUT`.
    put => Put;
    /// Handle `DELETE`.
    delete => Delete;
    /// Handle `PATCH`.
    patch => Patch;
    /// Handle `OPTIONS`.
    options => Options;
}

/// Why a route could not be registered.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteError {
    /// The pattern does not start with `/`, or has a malformed `{param}`.
    InvalidPattern(String),
    /// Another route already handles this path and method, or names the
    /// parameter at this position differently.
    Conflict(String),
    /// The pattern captures more than [`Params::CAPACITY`] parameters.
    TooManyParams(String),
}

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouteError::InvalidPattern(p) => write!(f, "invalid route pattern {p:?}"),
            RouteError::Conflict(p) => write!(f, "route {p:?} conflicts with an earlier route"),
            RouteError::TooManyParams(p) => write!(f, "route {p:?} has too many parameters"),
        }
    }
}

impl std::error::Error for RouteError {}

/// Whether two path segments are equal.
///
/// The empty segment, which is what `/` has, is not passed on to `memcmp`:
/// an empty string may point nowhere, and on x86-64 with AVX-512 glibc reads
/// it with a masked load, which the processor handles hundreds of cycles
/// slower when the address is not mapped.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && (a.is_empty() || a == b)
}

#[derive(Default)]
struct Node {
    statics: Vec<(Box<str>, Node)>,
    param: Option<(Box<str>, Box<Node>)>,
    wildcard: Option<(Box<str>, Box<Node>)>,
    handlers: [Option<BoxHandler>; Method::COUNT],
    streams: [Option<BoxStream>; Method::COUNT],
}

enum Segment<'p> {
    Static(&'p str),
    Param(&'p str),
    Wildcard(&'p str),
}

fn parse_pattern(pattern: &str) -> Result<Vec<Segment<'_>>, RouteError> {
    let invalid = || RouteError::InvalidPattern(pattern.to_owned());
    let rest = pattern.strip_prefix('/').ok_or_else(invalid)?;
    let mut segments = Vec::new();
    let mut params = 0;
    let mut parts = rest.split('/').peekable();
    while let Some(part) = parts.next() {
        let inner = part.strip_prefix('{').and_then(|p| p.strip_suffix('}'));
        let segment = match inner {
            Some(name) => {
                params += 1;
                match name.strip_prefix('*') {
                    Some(name) if parts.peek().is_none() => Segment::Wildcard(name),
                    Some(_) => return Err(invalid()),
                    None => Segment::Param(name),
                }
            }
            None if part.contains(['{', '}']) => return Err(invalid()),
            None => Segment::Static(part),
        };
        if let Segment::Param(name) | Segment::Wildcard(name) = segment {
            if name.is_empty() || name.contains(['{', '}', '*']) {
                return Err(invalid());
            }
        }
        segments.push(segment);
    }
    if params > Params::CAPACITY {
        return Err(RouteError::TooManyParams(pattern.to_owned()));
    }
    Ok(segments)
}

impl Node {
    fn insert(&mut self, pattern: &str, methods: MethodRouter) -> Result<(), RouteError> {
        let conflict = || RouteError::Conflict(pattern.to_owned());
        let mut node = self;
        for segment in parse_pattern(pattern)? {
            node = match segment {
                Segment::Static(text) => {
                    let at = match node.statics.iter().position(|(s, _)| &**s == text) {
                        Some(at) => at,
                        None => {
                            node.statics.push((text.into(), Node::default()));
                            node.statics.len() - 1
                        }
                    };
                    match node.statics.get_mut(at) {
                        Some((_, child)) => child,
                        None => return Err(conflict()),
                    }
                }
                Segment::Param(name) => {
                    let (existing, child) = node
                        .param
                        .get_or_insert_with(|| (name.into(), Box::default()));
                    if &**existing != name {
                        return Err(conflict());
                    }
                    child
                }
                Segment::Wildcard(name) => {
                    let (existing, child) = node
                        .wildcard
                        .get_or_insert_with(|| (name.into(), Box::default()));
                    if &**existing != name {
                        return Err(conflict());
                    }
                    child
                }
            };
        }
        // A method is handled one way or the other, never both.
        let taken = |node: &Node, at: usize| {
            node.handlers.get(at).is_some_and(Option::is_some)
                || node.streams.get(at).is_some_and(Option::is_some)
        };
        let incoming = methods.handlers.iter().zip(&methods.streams);
        for (at, (handler, stream)) in incoming.enumerate() {
            let both = handler.is_some() && stream.is_some();
            if both || ((handler.is_some() || stream.is_some()) && taken(node, at)) {
                return Err(conflict());
            }
        }
        for (slot, handler) in node.handlers.iter_mut().zip(methods.handlers) {
            if handler.is_some() {
                *slot = handler;
            }
        }
        for (slot, stream) in node.streams.iter_mut().zip(methods.streams) {
            if stream.is_some() {
                *slot = stream;
            }
        }
        Ok(())
    }

    fn is_endpoint(&self) -> bool {
        self.handlers.iter().any(Option::is_some) || self.streams.iter().any(Option::is_some)
    }

    fn stream_for(&self, method: Method) -> Option<&dyn ErasedStream> {
        self.streams.get(method.index()).and_then(Option::as_deref)
    }

    /// Find the node for `rest`, the path after a leading `/`. Static
    /// segments win over parameters, which win over a wildcard. The
    /// recursion is at most as deep as the deepest registered route.
    fn find<'a>(&'a self, rest: Option<&'a str>, params: &mut Params<'a>) -> Option<&'a Node> {
        let Some(rest) = rest else {
            return self.is_endpoint().then_some(self);
        };
        let (segment, tail) = match rest.split_once('/') {
            Some((segment, tail)) => (segment, Some(tail)),
            None => (rest, None),
        };
        for (text, child) in &self.statics {
            if same(text, segment) {
                if let Some(found) = child.find(tail, params) {
                    return Some(found);
                }
            }
        }
        let mark = params.len();
        if let Some((name, child)) = &self.param {
            if !segment.is_empty() && params.push(name, segment) {
                if let Some(found) = child.find(tail, params) {
                    return Some(found);
                }
                params.truncate(mark);
            }
        }
        if let Some((name, child)) = &self.wildcard {
            if !rest.is_empty() && child.is_endpoint() && params.push(name, rest) {
                return Some(child);
            }
        }
        None
    }
}

/// Routes requests to handlers by path and method.
///
/// Patterns are `/`-separated. `{name}` captures one segment and `{*name}`,
/// allowed only at the end, captures the rest of the path; read captures
/// with [`Request::param`]. Paths are matched exactly as sent: they are not
/// percent-decoded, and `/a` and `/a/` are different routes.
///
/// A handler is any async function from [`Request`] to something that
/// implements [`IntoResponse`].
///
/// ```
/// use kinetio_http::{routing::get, Request, Router, StatusCode};
///
/// async fn show(req: Request<'_>) -> Result<String, StatusCode> {
///     let id: u64 = req
///         .param("id")
///         .and_then(|id| id.parse().ok())
///         .ok_or(StatusCode::BAD_REQUEST)?;
///     Ok(format!("user {id}"))
/// }
///
/// let app = Router::new()
///     .route("/", get(async |_req: Request<'_>| "home"))
///     .route("/users/{id}", get(show));
/// assert!(app.error().is_none());
/// ```
#[must_use]
pub struct Router {
    root: Node,
    fallback: Option<BoxHandler>,
    error: Option<RouteError>,
    /// Whether any route is a stream; while none is, asking costs nothing.
    has_streams: bool,
    /// Future storage, one slot per request in flight on this router.
    slots: RefCell<Vec<FutureSlot>>,
}

impl Router {
    /// A router with no routes.
    pub fn new() -> Router {
        Router {
            root: Node::default(),
            fallback: None,
            error: None,
            has_streams: false,
            slots: RefCell::new(Vec::new()),
        }
    }

    /// Add a route.
    ///
    /// An invalid or conflicting pattern does not panic. The first such
    /// error is kept and reported by [`Router::error`], and the router then
    /// answers every request with `500 Internal Server Error`, so a broken
    /// route table cannot go unnoticed. Use [`Router::try_route`] to handle
    /// the error at startup instead.
    pub fn route(mut self, pattern: &str, methods: MethodRouter) -> Router {
        self.has_streams |= methods.streams.iter().any(Option::is_some);
        if let Err(e) = self.root.insert(pattern, methods) {
            self.error.get_or_insert(e);
        }
        self
    }

    /// Add a route, reporting an invalid or conflicting pattern.
    ///
    /// # Errors
    /// See [`RouteError`].
    pub fn try_route(mut self, pattern: &str, methods: MethodRouter) -> Result<Router, RouteError> {
        self.has_streams |= methods.streams.iter().any(Option::is_some);
        self.root.insert(pattern, methods)?;
        Ok(self)
    }

    /// Handle requests that match no route (the default is an empty `404`).
    pub fn fallback<F, R>(mut self, handler: F) -> Router
    where
        F: for<'r> AsyncFn(Request<'r>) -> R + 'static,
        R: IntoResponse + 'static,
    {
        self.fallback = Some(erase(handler));
        self
    }

    /// The first error from [`Router::route`], if any.
    #[must_use]
    pub fn error(&self) -> Option<&RouteError> {
        self.error.as_ref()
    }

    async fn dispatch(&self, handler: &dyn ErasedHandler, req: Request<'_>) -> Response {
        let mut slot = self
            .slots
            .borrow_mut()
            .pop()
            .unwrap_or_else(FutureSlot::new);
        let response = handler.call(req, &mut slot).await;
        self.slots.borrow_mut().push(slot);
        response
    }
}

impl Default for Router {
    fn default() -> Self {
        Router::new()
    }
}

impl Service for Router {
    async fn call(&self, req: Request<'_>) -> Response {
        if self.error.is_some() {
            return Response::new(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let mut params = Params::new();
        let node = req
            .path()
            .strip_prefix('/')
            .and_then(|rest| self.root.find(Some(rest), &mut params));
        let Some(node) = node else {
            return match &self.fallback {
                Some(fallback) => self.dispatch(&**fallback, req).await,
                None => Response::new(StatusCode::NOT_FOUND),
            };
        };

        let handler_for = |m: Method| node.handlers.get(m.index()).and_then(Option::as_deref);
        let handler = handler_for(req.method()).or_else(|| {
            // HEAD falls back to GET; the server omits the body.
            (req.method() == Method::Head)
                .then(|| handler_for(Method::Get))
                .flatten()
        });
        match handler {
            Some(handler) => self.dispatch(handler, req.with_params(params)).await,
            None => {
                let mut allow = String::new();
                for method in Method::ALL {
                    let implied_head = method == Method::Head && handler_for(Method::Get).is_some();
                    let streamed = node.stream_for(method).is_some();
                    if handler_for(method).is_some() || implied_head || streamed {
                        if !allow.is_empty() {
                            allow.push_str(", ");
                        }
                        allow.push_str(method.as_str());
                    }
                }
                Response::new(StatusCode::METHOD_NOT_ALLOWED).header("allow", allow)
            }
        }
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        if !self.has_streams || self.error.is_some() {
            return false;
        }
        let mut params = Params::new();
        req.path()
            .strip_prefix('/')
            .and_then(|rest| self.root.find(Some(rest), &mut params))
            .is_some_and(|node| node.stream_for(req.method()).is_some())
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        let mut params = Params::new();
        let stream = req
            .path()
            .strip_prefix('/')
            .and_then(|rest| self.root.find(Some(rest), &mut params))
            .and_then(|node| node.stream_for(req.method()));
        // Without a handler the writer is dropped unused, which the
        // client sees as a server error; `is_stream` keeps that from
        // happening.
        if let Some(stream) = stream {
            stream.call(req.with_params(params), body, response).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::routing::{get, post};
    use super::*;
    use kinetio_http_core::{Headers, Version};
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        match fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("handler future was not ready"),
        }
    }

    fn send(router: &Router, method: Method, target: &str) -> (u16, String) {
        let req = Request::new(method, target, Version::Http11, Headers::empty(), b"");
        let (status, headers, body) = block_on(router.call(req)).into_parts();
        let mut text = String::from_utf8(body.as_bytes().to_vec()).unwrap();
        if let Some(allow) = headers.get("allow") {
            text = format!("allow={allow}");
        }
        (status.as_u16(), text)
    }

    async fn echo_params(req: Request<'_>) -> String {
        let mut out = String::new();
        for (name, value) in req.params().iter() {
            out.push_str(&format!("{name}={value};"));
        }
        out
    }

    fn app() -> Router {
        Router::new()
            .route("/", get(async |_: Request<'_>| "root"))
            .route(
                "/users",
                get(async |_: Request<'_>| "list")
                    .post(async |_: Request<'_>| (StatusCode::CREATED, "made")),
            )
            .route("/users/me", get(async |_: Request<'_>| "me"))
            .route("/users/{id}", get(echo_params))
            .route("/users/{id}/posts/{post}", get(echo_params))
            .route("/users/me/settings/{key}", get(echo_params))
            .route("/files/{*path}", get(echo_params))
            .route("/dir/", get(async |_: Request<'_>| "dir"))
    }

    #[test]
    fn matches_static_param_and_wildcard() {
        let app = app();
        assert!(app.error().is_none());
        assert_eq!(send(&app, Method::Get, "/"), (200, "root".into()));
        assert_eq!(send(&app, Method::Get, "/users"), (200, "list".into()));
        assert_eq!(send(&app, Method::Post, "/users"), (201, "made".into()));
        assert_eq!(send(&app, Method::Get, "/users/me"), (200, "me".into()));
        assert_eq!(send(&app, Method::Get, "/users/42"), (200, "id=42;".into()));
        assert_eq!(
            send(&app, Method::Get, "/users/42?x=1"),
            (200, "id=42;".into())
        );
        assert_eq!(
            send(&app, Method::Get, "/users/7/posts/9"),
            (200, "id=7;post=9;".into())
        );
        assert_eq!(
            send(&app, Method::Get, "/files/a/b/c.txt"),
            (200, "path=a/b/c.txt;".into())
        );
        assert_eq!(send(&app, Method::Get, "/dir/"), (200, "dir".into()));
    }

    #[test]
    fn backtracks_from_static_to_param() {
        let app = app();
        // `/users/me/...` first tries the static `me` branch, then falls
        // back to `{id}` = "me" without leaking the failed capture.
        assert_eq!(
            send(&app, Method::Get, "/users/me/posts/3"),
            (200, "id=me;post=3;".into())
        );
        assert_eq!(
            send(&app, Method::Get, "/users/me/settings/theme"),
            (200, "key=theme;".into())
        );
    }

    #[test]
    fn not_found_and_method_not_allowed() {
        let app = app();
        for target in [
            "/nope",
            "/users/",
            "/users/1/posts",
            "/files/",
            "/dir",
            "//",
            "/users//posts/1",
        ] {
            assert_eq!(send(&app, Method::Get, target).0, 404, "{target}");
        }
        assert_eq!(
            send(&app, Method::Delete, "/users"),
            (405, "allow=GET, HEAD, POST".into())
        );
        assert_eq!(send(&app, Method::Head, "/users"), (200, "list".into()));
        // A target that is not a path (`OPTIONS *`) matches no route.
        assert_eq!(send(&app, Method::Options, "*").0, 404);
    }

    #[test]
    fn fallback_handles_unmatched_paths() {
        let app = app().fallback(async |req: Request<'_>| {
            (StatusCode::NOT_FOUND, format!("no {}", req.path()))
        });
        assert_eq!(send(&app, Method::Get, "/nope"), (404, "no /nope".into()));
    }

    #[test]
    fn bad_routes_are_reported_and_fail_closed() {
        let h = || get(async |_: Request<'_>| "x");
        let invalid = |p: &str| {
            matches!(
                Router::new().try_route(p, h()),
                Err(RouteError::InvalidPattern(_))
            )
        };
        assert!(invalid("users"));
        assert!(invalid("/a/{}"));
        assert!(invalid("/a/{id"));
        assert!(invalid("/a/x{id}"));
        assert!(invalid("/a/{*rest}/b"));
        assert!(invalid("/a/{*}"));
        assert!(matches!(
            Router::new().route("/a", h()).try_route("/a", h()),
            Err(RouteError::Conflict(_))
        ));
        assert!(matches!(
            Router::new()
                .route("/a/{x}", h())
                .try_route("/a/{y}", post(async |_: Request<'_>| "x")),
            Err(RouteError::Conflict(_))
        ));
        assert!(Router::new()
            .route("/a", h())
            .try_route("/a", post(async |_: Request<'_>| "x"))
            .is_ok());
        assert!(matches!(
            Router::new().try_route("/{a}/{b}/{c}/{d}/{e}/{f}/{g}/{h}/{i}", h()),
            Err(RouteError::TooManyParams(_))
        ));

        let broken = Router::new().route("/ok", h()).route("nope", h());
        assert!(broken.error().is_some());
        assert_eq!(send(&broken, Method::Get, "/ok").0, 500);
    }

    #[test]
    fn slots_are_reused_across_requests() {
        let app = app();
        for _ in 0..3 {
            assert_eq!(send(&app, Method::Get, "/users/1").0, 200);
        }
        assert_eq!(app.slots.borrow().len(), 1);
    }
}
