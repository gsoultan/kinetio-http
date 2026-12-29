//! Routing calls to services.

use std::future::Future;
use std::time::Duration;

use kinetio_http_core::{HeaderList, Method, Request, Response, StatusCode, Version};
use kinetio_http_service::{BodyReader, ResponseWriter, Service};

use crate::call::{accepts_gzip, Call, Encoding, Format, Inbound, Out, Protocol};
use crate::context::ResponseMetadata;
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

    /// Whether the list has a service named `service`. Connect's unary
    /// calls look like any `application/json` POST, so they are only taken
    /// from the fallback for services that are here.
    fn has_service(&self, service: &str) -> bool {
        let _ = service;
        false
    }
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
    fn has_service(&self, service: &str) -> bool {
        service == S::NAME || self.tail.has_service(service)
    }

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
    max_memory: Option<usize>,
    read_timeout: Option<Duration>,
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
            max_memory: None,
            read_timeout: None,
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
            max_memory: self.max_memory,
            read_timeout: self.read_timeout,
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
            max_memory: self.max_memory,
            read_timeout: self.read_timeout,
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

    /// Set the most memory that the lists and maps in one request message
    /// may take. Default: 16 MiB plus 64 times the size of the message.
    ///
    /// An empty element is two bytes of a message but a whole struct in
    /// memory. Where messages may be large (a file in one field, say) but
    /// their lists are short, set this to a small part of the machine's
    /// memory. Packed numbers, text and bytes are not counted: the size of
    /// the message bounds those. A call that needs more ends with
    /// `resource_exhausted`.
    ///
    /// Once this is set, messages are read with
    /// [`Message::merge`](kinetio_http_protobuf::Message::merge) and its
    /// JSON counterpart, not with a `decode` that a type defines itself.
    #[must_use]
    pub fn max_message_memory(mut self, bytes: usize) -> Routes<L, F> {
        self.max_memory = Some(bytes);
        self
    }

    /// Give up on a caller that sends nothing at all for this long while a
    /// request message is awaited: the call ends with `DEADLINE_EXCEEDED`.
    /// Off by default, and a request that stops half way then stays in
    /// memory for as long as its connection lasts.
    ///
    /// The time starts anew with every byte, so a large request over a slow
    /// line may take as long as it needs. How long a handler works or
    /// answers does not matter either: nothing is awaited meanwhile. A
    /// handler that reads a stream of requests whose caller may be quiet for
    /// longer sets another limit, or none, with
    /// [`Streaming::set_read_timeout`](crate::Streaming::set_read_timeout).
    #[must_use]
    pub fn read_timeout(mut self, limit: Duration) -> Routes<L, F> {
        self.read_timeout = Some(limit);
        self
    }
}

/// The service and method a path names: `/package.Service/Method`.
fn service_method(path: &str) -> Option<(&str, &str)> {
    path.strip_prefix('/')
        .and_then(|path| path.split_once('/'))
        .filter(|(service, method)| !service.is_empty() && !method.is_empty())
}

/// A Connect unary call made with GET: its message format.
fn connect_get(req: &Request<'_>) -> Option<Format> {
    if req.method() != Method::Get {
        return None;
    }
    let query = req.query()?;
    let mut format = None;
    let mut message = false;
    for pair in query.split('&') {
        match pair.split_once('=').unwrap_or((pair, "")) {
            ("encoding", "proto") => format = Some(Format::Proto),
            ("encoding", "json") => format = Some(Format::Json),
            ("message", _) => message = true,
            _ => {}
        }
    }
    format.filter(|_| message)
}

impl<L: Dispatch, F> Routes<L, F> {
    /// The protocol and message format of an RPC, or `None` for a request
    /// that is not one and goes to the fallback.
    fn classify(&self, req: &Request<'_>) -> Option<(Protocol, Format)> {
        if let Some(found) = req
            .header("content-type")
            .and_then(Protocol::from_content_type)
        {
            if found.0 != Protocol::ConnectUnary {
                return Some(found);
            }
            // A JSON or protobuf POST is a Connect call only if it names a
            // service here (or says it is one).
            let named = service_method(req.path())
                .is_some_and(|(service, _)| self.services.has_service(service));
            return (named || req.header("connect-protocol-version").is_some()).then_some(found);
        }
        let format = connect_get(req)?;
        let (service, _) = service_method(req.path())?;
        self.services
            .has_service(service)
            .then_some((Protocol::ConnectUnary, format))
    }
}

impl<L: Dispatch, F> Routes<L, F> {
    /// Check the request, find the method and run it under its deadline.
    async fn run(
        &self,
        req: Request<'_>,
        body: BodyReader,
        out: &mut Out,
        meta: &ResponseMetadata,
        protocol: Protocol,
        format: Format,
    ) -> Result<(), Status> {
        let (service, method) = service_method(req.path())
            .ok_or_else(|| Status::unimplemented("the path is not /Service/Method"))?;
        let get = req.method() == Method::Get;
        let (encoding_header, accept_header, timeout_header) = match protocol {
            Protocol::ConnectUnary => ("content-encoding", "accept-encoding", "connect-timeout-ms"),
            Protocol::ConnectStream => (
                "connect-content-encoding",
                "connect-accept-encoding",
                "connect-timeout-ms",
            ),
            _ => ("grpc-encoding", "grpc-accept-encoding", "grpc-timeout"),
        };
        if protocol.is_connect() {
            if let Some(version) = req.header("connect-protocol-version") {
                if version != "1" {
                    return Err(Status::invalid_argument(format!(
                        "connect-protocol-version {version} is not supported"
                    )));
                }
            }
        }
        let encoding_name = if get {
            req.query_param("compression")
        } else {
            req.header(encoding_header).map(std::borrow::Cow::Borrowed)
        };
        let encoding = match encoding_name.as_deref() {
            None | Some("") => Encoding::Identity,
            Some(name) => Encoding::parse(name).ok_or_else(|| {
                Status::unimplemented(format!("message encoding {name} is not supported"))
            })?,
        };
        if self.send_gzip && req.header(accept_header).is_some_and(accepts_gzip) {
            out.set_encoding(Encoding::Gzip);
        }
        let deadline = match req.header(timeout_header) {
            Some(value) => {
                let limit = if protocol.is_connect() {
                    crate::connect::parse_timeout(value)
                } else {
                    parse_timeout(value)
                };
                Some(limit.ok_or_else(|| {
                    Status::invalid_argument(format!("malformed {timeout_header}"))
                })?)
            }
            None => None,
        };
        let prefill = if get {
            Some(self.get_message(&req)?)
        } else {
            None
        };
        let call = Call {
            request: req,
            body,
            out,
            inbound: Inbound {
                max: self.max_message,
                memory: self.max_memory,
                read_timeout: self.read_timeout,
                encoding,
                format,
                text: protocol == Protocol::WebText,
                bare: protocol == Protocol::ConnectUnary,
                connect: protocol.is_connect(),
            },
            prefill,
            meta,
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

    /// The request message of a Connect GET: the `message` parameter,
    /// percent-decoded, and base64 (URL alphabet) when `base64=1`.
    fn get_message(&self, req: &Request<'_>) -> Result<Vec<u8>, Status> {
        let message = req
            .query_param("message")
            .ok_or_else(|| Status::invalid_argument("the message parameter is malformed"))?;
        let mut bytes = kinetio_http_core::pool::take();
        if req.query_param("base64").as_deref() == Some("1") {
            if !kinetio_http_protobuf::json::decode_base64(message.as_bytes(), &mut bytes) {
                return Err(Status::invalid_argument(
                    "the message parameter is not base64",
                ));
            }
        } else {
            bytes.extend_from_slice(message.as_bytes());
        }
        if bytes.len() > self.max_message {
            return Err(Status::resource_exhausted(format!(
                "the request is over the limit of {} bytes",
                self.max_message
            )));
        }
        Ok(bytes)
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
                ("access-control-allow-methods", "POST, GET"),
                (
                    "access-control-allow-headers",
                    "content-type, x-grpc-web, x-user-agent, grpc-timeout, grpc-encoding, \
                     grpc-accept-encoding, connect-protocol-version, connect-timeout-ms, \
                     connect-content-encoding, connect-accept-encoding, content-encoding, \
                     accept-encoding, authorization",
                ),
                ("access-control-max-age", "86400"),
            ] {
                response = response.header(name, value);
            }
            return response;
        }
        if self.classify(&req).is_some() {
            // Only reached for requests that are not streamed.
            return Response::new(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        self.fallback.call(req).await
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        self.classify(req).is_some() || self.fallback.is_stream(req)
    }

    async fn call_stream(&self, req: Request<'_>, body: BodyReader, response: ResponseWriter) {
        let Some((protocol, format)) = self.classify(&req) else {
            return self.fallback.call_stream(req, body, response).await;
        };
        let get = req.method() == Method::Get;
        if req.method() != Method::Post && !(get && protocol == Protocol::ConnectUnary) {
            return response.respond(StatusCode::METHOD_NOT_ALLOWED, HeaderList::new());
        }
        if protocol == Protocol::Grpc && matches!(req.version(), Version::Http10 | Version::Http11)
        {
            // gRPC needs trailers, which HTTP/1.1 does not carry here;
            // gRPC-Web and Connect are the ways over HTTP/1.1.
            return response.respond(StatusCode::HTTP_VERSION_NOT_SUPPORTED, HeaderList::new());
        }
        let mut out = Out::new(response, protocol, format, self.web_cors);
        let meta = ResponseMetadata::new();
        let status = match self.run(req, body, &mut out, &meta, protocol, format).await {
            Ok(()) => Status::ok(),
            Err(status) => status,
        };
        out.finish(&status, &meta).await;
    }
}
