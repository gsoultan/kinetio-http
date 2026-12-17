//! Middleware that needs the runtime's timers.

use std::time::Duration;

use kinetio_http_core::{Request, Response, StatusCode};
use kinetio_http_service::{Layer, Service};

/// Gives the inner service a time budget per request. When it runs out the
/// handler is cancelled and the client gets `503 Service Unavailable`.
#[derive(Clone, Copy, Debug)]
pub struct Timeout {
    limit: Duration,
}

impl Timeout {
    /// Allow each request at most `limit`.
    #[must_use]
    pub const fn new(limit: Duration) -> Timeout {
        Timeout { limit }
    }
}

impl<S> Layer<S> for Timeout {
    type Service = TimeoutService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        TimeoutService {
            inner,
            limit: self.limit,
        }
    }
}

/// The service produced by [`Timeout`].
#[derive(Debug)]
pub struct TimeoutService<S> {
    inner: S,
    limit: Duration,
}

impl<S: Service> Service for TimeoutService<S> {
    kinetio_http_service::forward_stream!();

    async fn call(&self, req: Request<'_>) -> Response {
        match kinetio::time::timeout(self.limit, self.inner.call(req)).await {
            Ok(response) => response,
            Err(_) => Response::new(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
}
