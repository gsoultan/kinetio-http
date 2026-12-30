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
//! The same services answer gRPC-Web and the Connect protocol
//! (connectrpc.com): unary calls as plain HTTP requests, by POST or GET,
//! and streams in Connect's envelopes, each with messages in protobuf's
//! binary format or its canonical JSON mapping. Browsers on connect-es and
//! clients on connect-go call them with no proxy in front.
//!
//! Handlers add response headers and trailers through the call's
//! [`Context`], and errors carry details ([`Status::with_detail`]):
//! `grpc-status-details-bin` over gRPC and gRPC-Web, the error's `details`
//! over Connect.
//!
//! Deadlines (`grpc-timeout`, `connect-timeout-ms`) cancel the handler when
//! they pass; so does the caller resetting the stream. A caller or a server
//! that goes silent can be given up on, however long a message that keeps
//! coming may take: [`Routes::read_timeout`], [`Streaming::set_read_timeout`]
//! and [`Channel::with_read_timeout`]. Messages compressed with gzip are
//! read, and responses are compressed when [`Routes::send_gzip`] is on.

#![forbid(unsafe_code)]

mod base64;
mod call;
mod client;
mod connect;
mod context;
mod health;
mod reflection;
mod routes;
mod silence;
mod status;

pub use call::{Call, Sink, Streaming};
pub use client::{Channel, ClientCall};
pub use context::Context;
pub use health::Health;
pub use reflection::{Reflection, ReflectionV1Alpha};
pub use routes::{Cons, Dispatch, GrpcService, Nil, NotFound, Routes};
pub use status::{Code, ErrorDetail, Status};
