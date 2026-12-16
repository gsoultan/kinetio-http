//! Built-in middleware that needs no runtime.
//!
//! Each layer wraps a service in a generic struct, so a stack of layers is
//! one concrete type and calls through it are direct. State is per core and
//! lock-free: every core builds its own copy of the stack.

use std::borrow::Cow;
use std::cell::Cell;
use std::time::{Duration, Instant};

use kinetio_http_core::{Request, Response, StatusCode};

use crate::{Layer, Service};

/// Adds [`ServiceExt::layer`] to every service.
pub trait ServiceExt: Service + Sized {
    /// Wrap this service in `layer`. The last layer added runs first.
    fn layer<L: Layer<Self>>(self, layer: L) -> L::Service {
        layer.layer(self)
    }
}

impl<S: Service> ServiceExt for S {}

/// Rejects requests with `503 Service Unavailable` while more than `max`
/// are already in flight on this core, instead of queueing them.
#[derive(Clone, Copy, Debug)]
pub struct ConcurrencyLimit {
    max: usize,
}

impl ConcurrencyLimit {
    /// Allow at most `max` requests in flight per core.
    #[must_use]
    pub const fn new(max: usize) -> ConcurrencyLimit {
        ConcurrencyLimit { max }
    }
}

impl<S> Layer<S> for ConcurrencyLimit {
    type Service = ConcurrencyLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ConcurrencyLimitService {
            inner,
            max: self.max,
            in_flight: Cell::new(0),
        }
    }
}

/// The service produced by [`ConcurrencyLimit`].
#[derive(Debug)]
pub struct ConcurrencyLimitService<S> {
    inner: S,
    max: usize,
    in_flight: Cell<usize>,
}

struct InFlight<'a>(&'a Cell<usize>);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

impl<S: Service> Service for ConcurrencyLimitService<S> {
    crate::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        if self.in_flight.get() >= self.max {
            return Response::new(StatusCode::SERVICE_UNAVAILABLE);
        }
        self.in_flight.set(self.in_flight.get().saturating_add(1));
        // The guard also releases the slot if the request is cancelled.
        let _guard = InFlight(&self.in_flight);
        self.inner.call(req).await
    }
}

/// Adds a header to every response that does not already have it.
#[derive(Clone, Debug)]
pub struct SetResponseHeader {
    name: Cow<'static, str>,
    value: Cow<'static, str>,
}

impl SetResponseHeader {
    /// Add `name: value` to responses that lack a `name` header.
    pub fn new(
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) -> SetResponseHeader {
        SetResponseHeader {
            name: name.into(),
            value: value.into(),
        }
    }
}

impl<S> Layer<S> for SetResponseHeader {
    type Service = SetResponseHeaderService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SetResponseHeaderService {
            inner,
            header: self.clone(),
        }
    }
}

/// The service produced by [`SetResponseHeader`].
#[derive(Debug)]
pub struct SetResponseHeaderService<S> {
    inner: S,
    header: SetResponseHeader,
}

impl<S: Service> Service for SetResponseHeaderService<S> {
    crate::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        let response = self.inner.call(req).await;
        if response.headers().get(&self.header.name).is_some() {
            return response;
        }
        response.header(self.header.name.clone(), self.header.value.clone())
    }
}

/// Calls a function after every request with the request, the response and
/// the time the inner service took: the hook for access logs and metrics.
#[derive(Clone, Copy, Debug)]
pub struct Trace<F> {
    on_response: F,
}

impl<F> Trace<F>
where
    F: Fn(&Request<'_>, &Response, Duration),
{
    /// Call `on_response` after each request.
    pub const fn new(on_response: F) -> Trace<F> {
        Trace { on_response }
    }
}

impl<S, F: Clone> Layer<S> for Trace<F> {
    type Service = TraceService<S, F>;

    fn layer(&self, inner: S) -> Self::Service {
        TraceService {
            inner,
            on_response: self.on_response.clone(),
        }
    }
}

/// The service produced by [`Trace`].
#[derive(Debug)]
pub struct TraceService<S, F> {
    inner: S,
    on_response: F,
}

impl<S, F> Service for TraceService<S, F>
where
    S: Service,
    F: Fn(&Request<'_>, &Response, Duration),
{
    crate::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        let started = Instant::now();
        let response = self.inner.call(req).await;
        (self.on_response)(&req, &response, started.elapsed());
        response
    }
}

/// Transforms every response with a function.
#[derive(Clone, Copy, Debug)]
pub struct MapResponse<F> {
    map: F,
}

impl<F: Fn(Response) -> Response> MapResponse<F> {
    /// Pass each response through `map`.
    pub const fn new(map: F) -> MapResponse<F> {
        MapResponse { map }
    }
}

impl<S, F: Clone> Layer<S> for MapResponse<F> {
    type Service = MapResponseService<S, F>;

    fn layer(&self, inner: S) -> Self::Service {
        MapResponseService {
            inner,
            map: self.map.clone(),
        }
    }
}

/// The service produced by [`MapResponse`].
#[derive(Debug)]
pub struct MapResponseService<S, F> {
    inner: S,
    map: F,
}

impl<S: Service, F: Fn(Response) -> Response> Service for MapResponseService<S, F> {
    crate::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        (self.map)(self.inner.call(req).await)
    }
}
