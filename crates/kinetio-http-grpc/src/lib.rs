//! gRPC over kinetio-http's HTTP/2, written from scratch.
//!
//! A service implements [`GrpcService`]: it names itself and dispatches
//! each method to one of the four call shapes on [`Call`]. Services are
//! collected in [`Routes`], which is an ordinary kinetio-http `Service`, so it
//! can be served directly or wrapped around a `Router` to share a port
//! with plain HTTP.
//!
//! [`Channel`] calls services on other servers, over kinetio-http's own
//! HTTP/2 client.
//!
//! Deadlines (`grpc-timeout`) cancel the handler when they pass; so does
//! the caller resetting the stream. Messages compressed with gzip are
//! read, and responses are compressed when [`Routes::send_gzip`] is on.

#![forbid(unsafe_code)]

mod base64;
mod call;
mod client;
mod health;
mod reflection;
mod routes;
mod status;

pub use call::{Call, Sink, Streaming};
pub use client::{Channel, ClientCall};
pub use health::Health;
pub use reflection::{Reflection, ReflectionV1Alpha};
pub use routes::{Cons, Dispatch, GrpcService, Nil, NotFound, Routes};
pub use status::{Code, Status};
