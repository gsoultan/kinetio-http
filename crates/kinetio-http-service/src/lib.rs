//! The [`Service`] and [`Layer`] traits.
//!
//! A service turns a request into a response. Unlike tower's trait, `call`
//! takes `&self`, is an `async fn`, and has no `Send` bound: a service lives
//! on one core and may hold `Rc` and `RefCell` state. Middleware composes as
//! generic types, so a stack of layers compiles to direct calls.

#![forbid(unsafe_code)]

pub mod layer;
pub mod stream;

use std::future::Future;
use std::rc::Rc;

pub use kinetio_http_core::{IntoResponse, Request, Response};
pub use layer::ServiceExt;
pub use stream::{BodyReader, ResponseWriter};

/// An asynchronous function from a request to a response.
pub trait Service {
    /// Handle one request.
    ///
    /// If the client goes away meanwhile, the server drops this future
    /// where it waits, rather than let it work for nobody. What must be
    /// finished all the same belongs in a task of its own.
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response>;

    /// Whether the request with this head should go to
    /// [`Service::call_stream`] instead of [`Service::call`]. Asked before
    /// the body has arrived, so `req.body()` is empty. Defaults to no.
    fn is_stream(&self, req: &Request<'_>) -> bool {
        let _ = req;
        false
    }

    /// Handle one request as a stream: read the body from `body` as it
    /// arrives and write the response to `response` in pieces. Only called
    /// for requests [`Service::is_stream`] accepted.
    ///
    /// If the client goes away before the response has ended, the server
    /// drops the future, as with [`Service::call`].
    fn call_stream(
        &self,
        req: Request<'_>,
        body: BodyReader,
        response: ResponseWriter,
    ) -> impl Future<Output = ()> {
        let _ = (req, body);
        response.respond(
            kinetio_http_core::StatusCode::NOT_IMPLEMENTED,
            kinetio_http_core::HeaderList::new(),
        );
        std::future::ready(())
    }
}

impl<S: Service + ?Sized> Service for &S {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        (**self).call(req)
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        (**self).is_stream(req)
    }

    fn call_stream(
        &self,
        req: Request<'_>,
        body: BodyReader,
        response: ResponseWriter,
    ) -> impl Future<Output = ()> {
        (**self).call_stream(req, body, response)
    }
}

impl<S: Service + ?Sized> Service for Rc<S> {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        (**self).call(req)
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        (**self).is_stream(req)
    }

    fn call_stream(
        &self,
        req: Request<'_>,
        body: BodyReader,
        response: ResponseWriter,
    ) -> impl Future<Output = ()> {
        (**self).call_stream(req, body, response)
    }
}

/// Wraps a service to add behaviour before or after it (middleware).
pub trait Layer<S> {
    /// The wrapped service.
    type Service;

    /// Wrap `inner`.
    fn layer(&self, inner: S) -> Self::Service;
}

/// A [`Service`] made from an async function or closure.
#[derive(Clone, Copy, Debug)]
pub struct ServiceFn<F> {
    f: F,
}

/// Turn an async function into a [`Service`].
///
/// ```
/// use kinetio_http_service::{service_fn, Request, Response};
///
/// async fn hello(_req: Request<'_>) -> Response {
///     Response::text("hello")
/// }
/// let service = service_fn(hello);
/// # let _ = service;
/// ```
pub fn service_fn<F, R>(f: F) -> ServiceFn<F>
where
    F: for<'a> AsyncFn(Request<'a>) -> R,
    R: IntoResponse,
{
    ServiceFn { f }
}

impl<F, R> Service for ServiceFn<F>
where
    F: for<'a> AsyncFn(Request<'a>) -> R,
    R: IntoResponse,
{
    async fn call(&self, req: Request<'_>) -> Response {
        (self.f)(req).await.into_response()
    }
}

/// Implements the streaming half of [`Service`] for a middleware by
/// passing streamed requests straight to `self.inner`. Use it inside the
/// `impl Service` block of a layer that only cares about
/// [`Service::call`].
#[macro_export]
macro_rules! forward_stream {
    () => {
        fn is_stream(&self, req: &$crate::Request<'_>) -> bool {
            $crate::Service::is_stream(&self.inner, req)
        }

        fn call_stream(
            &self,
            req: $crate::Request<'_>,
            body: $crate::BodyReader,
            response: $crate::ResponseWriter,
        ) -> impl ::std::future::Future<Output = ()> {
            $crate::Service::call_stream(&self.inner, req, body, response)
        }
    };
}
