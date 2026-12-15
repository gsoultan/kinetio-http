//! The [`Service`] and [`Layer`] traits.
//!
//! A service turns a request into a response. Unlike tower's trait, `call`
//! takes `&self`, is an `async fn`, and has no `Send` bound: a service lives
//! on one core and may hold `Rc` and `RefCell` state. Middleware composes as
//! generic types, so a stack of layers compiles to direct calls.

#![forbid(unsafe_code)]

pub mod layer;

use std::future::Future;
use std::rc::Rc;

pub use layer::ServiceExt;
pub use tachyon_core::{IntoResponse, Request, Response};

/// An asynchronous function from a request to a response.
pub trait Service {
    /// Handle one request.
    ///
    /// Errors are part of the response: a service that fails returns the
    /// status code that describes the failure.
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response>;
}

impl<S: Service + ?Sized> Service for &S {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        (**self).call(req)
    }
}

impl<S: Service + ?Sized> Service for Rc<S> {
    fn call(&self, req: Request<'_>) -> impl Future<Output = Response> {
        (**self).call(req)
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
/// use tachyon_service::{service_fn, Request, Response};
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
