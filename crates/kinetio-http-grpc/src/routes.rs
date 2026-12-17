//! Routing calls to services.

use std::future::Future;

use kinetio_http_core::{HeaderList, Method, Request, Response, StatusCode, Version};
use kinetio_http_service::{BodyReader, ResponseWriter, Service};

use crate::call::{accepts_gzip, Call, Encoding, Out, Protocol};
use crate::status::parse_timeout;
use crate::Status;

/// The default limit on one request message: 4 MiB, as in other gRPC
/// implementations.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// A gRPC service: a set of methods under one name.
pub trait GrpcService {
    /// The full service name, as in the `.proto` file: `package.Service`.
    const NAME: &'static str;

    /// Handle a call to `method`. Finish known methods with the matching
    /// method of [`Call`]; return [`Status::unimplemented`] for the rest.
    fn call(&self, method: &str, call: Call<'_>) -> impl Future<Output = Result<(), Status>>;
}

/// A list of services, searched by name. Built by
/// [`Routes::add_service`]; the list is a type, so dispatch is static.
pub trait Dispatch {
    /// Route a call to `service`.
    fn dispatch(
        &self,
        service: &str,
        method: &str,
        call: Call<'_>,
    ) -> impl Future<Output = Result<(), Status>>;
}

/// The empty service list.
#[derive(Clone, Copy, Debug, Default)]
pub struct Nil;

/// A service followed by more services.
#[derive(Clone, Copy, Debug)]
pub struct Cons<S, L> {
    head: S,
    tail: L,
}

impl Dispatch for Nil {
    async fn dispatch(&self, service: &str, _: &str, _: Call<'_>) -> Result<(), Status> {
        Err(Status::unimplemented(format!("unknown service {service}")))
    }
}

impl<S: GrpcService, L: Dispatch> Dispatch for Cons<S, L> {
    async fn dispatch(&self, service: &str, method: &str, call: Call<'_>) -> Result<(), Status> {
        if service == S::NAME {
            self.head.call(method, call).await
        } else {
            self.tail.dispatch(service, method, call).await
        }
    }
}

/// Answers everything that is not gRPC with `404 Not Found`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NotFound;

impl Service for NotFound {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::new(StatusCode::NOT_FOUND)
    }
}

/// A [`Service`] that serves gRPC calls and passes every other request to
/// a fallback, so gRPC and plain HTTP can share a port.
#[derive(Clone, Copy, Debug)]
pub struct Routes<L = Nil, F = NotFound> {
    services: L,
    fallback: F,
    max_message: usize,
    send_gzip: bool,
    web_cors: Option<&'static str>,
}

impl Routes {
    /// No services yet; non-gRPC requests get `404`.
    #[must_use]
    pub fn new() -> Routes {
        Routes {
            services: Nil,
            fallback: NotFound,
            max_message: MAX_MESSAGE,
            send_gzip: false,
            web_cors: None,
        }
    }
}

impl Default for Routes {
    fn default() -> Routes {
        Routes::new()
    }
}

impl<L, F> Routes<L, F> {
    /// Add a service.
    #[must_use]
    pub fn add_service<S: GrpcService>(self, service: S) -> Routes<Cons<S, L>, F> {
        Routes {
            services: Cons {
                head: service,
                tail: self.services,
            },
            fallback: self.fallback,
            max_message: self.max_message,
            send_gzip: self.send_gzip,
            web_cors: self.web_cors,
        }
    }

    /// Send requests that are not gRPC to `fallback`, for example a
    /// `Router`.
    #[must_use]
    pub fn fallback<F2: Service>(self, fallback: F2) -> Routes<L, F2> {
        Routes {
            services: self.services,
            fallback,
            max_message: self.max_message,
            send_gzip: self.send_gzip,
            web_cors: self.web_cors,
        }
    }

    /// Compress response messages with gzip when the caller accepts it
    /// (`grpc-accept-encoding`). Off by default: it costs CPU, and pays
    /// only for large messages over slow links. Compressed requests are
    /// always accepted.
    #[must_use]
    pub fn send_gzip(mut self, on: bool) -> Routes<L, F> {
        self.send_gzip = on;
        self
    }

    /// Let browser pages from `origin` (or `"*"` for any) make gRPC-Web
    /// calls: answer their CORS preflight requests for gRPC paths, and
    /// mark gRPC-Web responses as readable by them. gRPC-Web itself is
    /// always served; this is only for pages on another origin.
    #[must_use]
    pub fn grpc_web_cors(mut self, origin: &'static str) -> Routes<L, F> {
        self.web_cors = Some(origin);
        self
    }

    /// Set the largest request message accepted. Default 4 MiB.
    #[must_use]
    pub fn max_message_size(mut self, bytes: usize) -> Routes<L, F> {
        self.max_message = bytes;
        self
    }
}

fn is_grpc(req: &Request<'_>) -> bool {
    req.header("content-type")
        .is_some_and(|t| t.starts_with("application/grpc"))
}

impl<L: Dispatch, F> Routes<L, F> {
    /// Check the request, find the method and run it under its deadline.
    async fn run(
        &self,
        req: Request<'_>,
        body: BodyReader,
        out: &mut Out,
        protocol: Protocol,
    ) -> Result<(), Status> {
        let (service, method) = req
            .path()
            .strip_prefix('/')
            .and_then(|path| path.split_once('/'))
            .ok_or_else(|| Status::unimplemented("the path is not /Service/Method"))?;
        let encoding = match req.header("grpc-encoding") {
            None => Encoding::Identity,
            Some(name) => Encoding::parse(name).ok_or_else(|| {
                Status::unimplemented(format!("message encoding {name} is not supported"))
            })?,
        };
        if self.send_gzip && req.header("grpc-accept-encoding").is_some_and(accepts_gzip) {
            out.set_encoding(Encoding::Gzip);
        }
        let deadline = match req.header("grpc-timeout") {
            Some(value) => Some(
                parse_timeout(value)
                    .ok_or_else(|| Status::invalid_argument("malformed grpc-timeout"))?,
            ),
            None => None,
        };
        let call = Call {
            request: req,
            body,
            out,
            max_message: self.max_message,
            encoding,
            text: protocol == Protocol::WebText,
        };
        let work = self.services.dispatch(service, method, call);
        match deadline {
            // Dropping the handler when time is up is the cancellation.
            Some(limit) => kinetio_http_io::time::timeout(limit, work)
                .await
                .unwrap_or_else(|_| Err(Status::deadline_exceeded("the deadline passed"))),
            None => work.await,
        }
    }
}

/// Whether `req` is a CORS preflight for a gRPC-Web call.
fn is_preflight(req: &Request<'_>) -> bool {
    req.method() == Method::Options
        && req.header("access-control-request-method").is_some()
        && req.path().strip_prefix('/').is_some_and(|path| {
            path.split_once('/')
                .is_some_and(|(s, m)| s.contains('.') && !m.is_empty())
        })
}

impl<L: Dispatch, F: Service> Service for Routes<L, F> {
    async fn call(&self, req: Request<'_>) -> Response {
        if let (Some(origin), true) = (self.web_cors, is_preflight(&req)) {
            let mut response = Response::new(StatusCode::NO_CONTENT);
            for (name, value) in [
                ("access-control-allow-origin", origin),
                ("access-control-allow-methods", "POST"),
                (
                    "access-control-allow-headers",
                    "content-type, x-grpc-web, x-user-agent, grpc-timeout, grpc-encoding, grpc-accept-encoding, authorization",
                ),
                ("access-control-max-age", "86400"),
            ] {
                response = response.header(name, value);
            }
            return response;
        }
        if is_grpc(&req) {
            // Only reached for requests that are not streamed.
            return Response::new(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        self.fallback.call(req).await
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        is_grpc(req) || self.fallback.is_stream(req)
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        if !is_grpc(&req) {
            return self.fallback.call_stream(req, body, response).await;
        }
        if req.method() != Method::Post {
            return response.respond(StatusCode::METHOD_NOT_ALLOWED, HeaderList::new());
        }
        let Some(protocol) = req
            .header("content-type")
            .and_then(Protocol::from_content_type)
        else {
            return response.respond(StatusCode::UNSUPPORTED_MEDIA_TYPE, HeaderList::new());
        };
        if protocol == Protocol::Grpc && matches!(req.version(), Version::Http10 | Version::Http11)
        {
            // gRPC needs trailers, which HTTP/1.1 does not carry here;
            // gRPC-Web is the way over HTTP/1.1.
            return response.respond(StatusCode::HTTP_VERSION_NOT_SUPPORTED, HeaderList::new());
        }
        let mut out = Out::new(response, protocol, self.web_cors);
        let status = match self.run(req, body, &mut out, protocol).await {
            Ok(()) => Status::ok(),
            Err(status) => status,
        };
        out.finish(&status).await;
    }
}
