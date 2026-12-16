//! One call: reading request messages and writing response messages.

use std::cell::RefCell;
use std::marker::PhantomData;

use kinetio_http_compress::{Deflater, InflateError};
use kinetio_http_core::{HeaderList, Headers, Request, StatusCode};
use kinetio_http_protobuf::Message;
use kinetio_http_service::{BodyReader, ResponseWriter};

use crate::Status;

/// Length of the prefix before every message: a compression flag and a
/// big-endian length.
const PREFIX: usize = 5;

/// The encodings this side can read, sent to the caller in
/// `grpc-accept-encoding`.
pub(crate) const ACCEPT_ENCODING: &str = "gzip";

/// Messages shorter than this are sent uncompressed even when the
/// response is gzip: a gzip member alone costs 18 bytes.
const MIN_COMPRESS: usize = 64;

thread_local! {
    /// One compressor per core: it holds a few hundred KiB of tables, and
    /// a call never holds it across an `await`.
    static DEFLATER: RefCell<Option<Deflater>> = const { RefCell::new(None) };
}

/// How the messages of one direction of a call are compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    Identity,
    Gzip,
}

impl Encoding {
    /// The encoding named by a `grpc-encoding` header, if it is one this
    /// side knows.
    pub(crate) fn parse(name: &str) -> Option<Encoding> {
        match name {
            "identity" => Some(Encoding::Identity),
            "gzip" => Some(Encoding::Gzip),
            _ => None,
        }
    }
}

/// How a call is carried over HTTP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// gRPC: HTTP/2 with the status in trailers.
    Grpc,
    /// gRPC-Web: the trailers travel at the end of the body, so it works
    /// over HTTP/1.1 and from browsers.
    Web,
    /// gRPC-Web with the body in base64, for clients that cannot handle
    /// binary bodies.
    WebText,
}

impl Protocol {
    /// The protocol a request's `content-type` names, if it is one.
    pub(crate) fn from_content_type(value: &str) -> Option<Protocol> {
        let (protocol, rest) = if let Some(rest) = value.strip_prefix("application/grpc-web-text") {
            (Protocol::WebText, rest)
        } else if let Some(rest) = value.strip_prefix("application/grpc-web") {
            (Protocol::Web, rest)
        } else {
            (Protocol::Grpc, value.strip_prefix("application/grpc")?)
        };
        (matches!(rest, "" | "+proto") || rest.starts_with(';') || rest.starts_with("+proto;"))
            .then_some(protocol)
    }

    fn content_type(self) -> &'static str {
        match self {
            Protocol::Grpc => "application/grpc",
            Protocol::Web => "application/grpc-web+proto",
            Protocol::WebText => "application/grpc-web-text+proto",
        }
    }
}

/// Whether a `grpc-accept-encoding` list names gzip.
pub(crate) fn accepts_gzip(list: &str) -> bool {
    list.split(',').any(|name| name.trim() == "gzip")
}

/// The next whole message at the front of `pending`, if one has
/// arrived: how many bytes it takes up, and its bytes, decompressed into
/// `plain` if need be.
///
/// # Errors
/// If the prefix is malformed, the message is over `max` bytes (before or
/// after decompression), or it is compressed when it should not be.
pub(crate) fn next_message<'b>(
    pending: &'b [u8],
    max: usize,
    encoding: Encoding,
    plain: &'b mut Vec<u8>,
) -> Result<Option<(usize, &'b [u8])>, Status> {
    let Some((&[flag, l0, l1, l2, l3], rest)) = pending.split_first_chunk::<PREFIX>() else {
        return Ok(None);
    };
    let compressed = match flag {
        0 => false,
        1 if encoding == Encoding::Gzip => true,
        1 => {
            return Err(Status::internal(
                "a compressed message without grpc-encoding",
            ))
        }
        _ => return Err(Status::internal("malformed message prefix")),
    };
    let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
    if len > max {
        return Err(Status::resource_exhausted(format!(
            "message of {len} bytes is over the limit of {max}"
        )));
    }
    let Some(bytes) = rest.get(..len) else {
        return Ok(None);
    };
    if !compressed {
        return Ok(Some((PREFIX + len, bytes)));
    }
    plain.clear();
    kinetio_http_compress::gunzip(bytes, plain, max).map_err(|error| match error {
        InflateError::TooLarge => Status::resource_exhausted(format!(
            "message is over the limit of {max} bytes once decompressed"
        )),
        _ => Status::internal("corrupt compressed message"),
    })?;
    Ok(Some((PREFIX + len, plain.as_slice())))
}

/// Append `message` to `buf` with its prefix, compressed with gzip when
/// `gzip` is set and it is long enough to gain from it.
///
/// # Errors
/// If the message is over 4 GiB.
pub(crate) fn frame_message<T: Message>(
    message: &T,
    gzip: bool,
    buf: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) -> Result<(), Status> {
    let start = buf.len();
    buf.resize(start + PREFIX, 0);
    message.encode(buf);
    if gzip && buf.len() - start - PREFIX >= MIN_COMPRESS {
        plain.clear();
        plain.extend_from_slice(buf.get(start + PREFIX..).unwrap_or(&[]));
        buf.truncate(start + PREFIX);
        DEFLATER.with_borrow_mut(|deflater| {
            let deflater = deflater.get_or_insert_with(Deflater::new);
            kinetio_http_compress::gzip(deflater, plain, buf);
        });
        if let Some(flag) = buf.get_mut(start) {
            *flag = 1;
        }
    }
    let len = u32::try_from(buf.len() - start - PREFIX)
        .map_err(|_| Status::resource_exhausted("message too large"))?;
    if let Some(slot) = buf.get_mut(start + 1..start + PREFIX) {
        slot.copy_from_slice(&len.to_be_bytes());
    }
    Ok(())
}

/// The response side of a call.
pub(crate) struct Out {
    response: ResponseWriter,
    started: bool,
    encoding: Encoding,
    protocol: Protocol,
    /// The origin gRPC-Web responses allow, if any.
    cors: Option<&'static str>,
    buf: Vec<u8>,
    plain: Vec<u8>,
    text: Vec<u8>,
}

impl Out {
    pub(crate) fn new(
        response: ResponseWriter,
        protocol: Protocol,
        cors: Option<&'static str>,
    ) -> Out {
        Out {
            response,
            started: false,
            encoding: Encoding::Identity,
            protocol,
            cors,
            buf: kinetio_http_core::pool::take(),
            plain: Vec::new(),
            text: Vec::new(),
        }
    }

    /// Compress the response messages with `encoding`. Only before the
    /// first message.
    pub(crate) fn set_encoding(&mut self, encoding: Encoding) {
        self.encoding = encoding;
    }

    fn head(&self) -> HeaderList {
        let mut headers = HeaderList::new();
        let _ = headers.insert("content-type", self.protocol.content_type());
        if self.encoding == Encoding::Gzip {
            let _ = headers.insert("grpc-encoding", "gzip");
        }
        let _ = headers.insert("grpc-accept-encoding", ACCEPT_ENCODING);
        if let (Some(origin), false) = (self.cors, self.protocol == Protocol::Grpc) {
            let _ = headers.insert("access-control-allow-origin", origin);
            let _ = headers.insert(
                "access-control-expose-headers",
                "grpc-status, grpc-message, grpc-encoding",
            );
        }
        headers
    }

    /// Write `self.buf` as body bytes, in base64 for gRPC-Web text.
    async fn write_buf(&mut self) -> Result<(), Status> {
        let bytes = if self.protocol == Protocol::WebText {
            self.text.clear();
            crate::base64::encode(&self.buf, &mut self.text);
            &mut self.text
        } else {
            &mut self.buf
        };
        // Hands the buffer over when nothing is queued: no copy.
        self.response
            .write_vec(bytes)
            .await
            .map_err(|_| Status::cancelled("the stream was reset"))
    }

    async fn send<T: Message>(&mut self, message: &T) -> Result<(), Status> {
        if !self.started {
            self.started = true;
            self.response.send_head(StatusCode::OK, self.head());
        }
        self.buf.clear();
        frame_message(
            message,
            self.encoding == Encoding::Gzip,
            &mut self.buf,
            &mut self.plain,
        )?;
        self.write_buf().await
    }

    /// End the call with `status`: in the trailers if anything was sent,
    /// otherwise in a response that is only a head ("trailers-only").
    /// gRPC-Web has no HTTP trailers: they are a last frame of the body,
    /// flagged 0x80, holding the fields as HTTP/1.1 header lines.
    pub(crate) async fn finish(mut self, status: &Status) {
        if self.started && self.protocol != Protocol::Grpc {
            let mut trailers = HeaderList::new();
            status.write(&mut trailers);
            self.buf.clear();
            self.buf.extend_from_slice(&[0x80, 0, 0, 0, 0]);
            for (name, value) in trailers.iter() {
                self.buf.extend_from_slice(name.as_bytes());
                self.buf.push(b':');
                self.buf.extend_from_slice(value.as_bytes());
                self.buf.extend_from_slice(b"\r\n");
            }
            let len = u32::try_from(self.buf.len() - PREFIX).unwrap_or(0);
            if let Some(slot) = self.buf.get_mut(1..PREFIX) {
                slot.copy_from_slice(&len.to_be_bytes());
            }
            if self.write_buf().await.is_ok() {
                self.response.finish(None);
            }
        } else if self.started {
            let mut trailers = HeaderList::new();
            status.write(&mut trailers);
            self.response.finish(Some(trailers));
        } else {
            let mut headers = self.head();
            status.write(&mut headers);
            self.response.respond(StatusCode::OK, headers);
        }
        kinetio_http_core::pool::give(std::mem::take(&mut self.buf));
    }
}

/// The request messages of a call, read as they arrive.
pub struct Streaming<T> {
    body: BodyReader,
    buf: Vec<u8>,
    pos: usize,
    max: usize,
    ended: bool,
    encoding: Encoding,
    plain: Vec<u8>,
    /// For gRPC-Web text: base64 read but not yet decoded.
    text: Option<Vec<u8>>,
    _message: PhantomData<fn() -> T>,
}

impl<T> Drop for Streaming<T> {
    fn drop(&mut self) {
        kinetio_http_core::pool::give(std::mem::take(&mut self.buf));
    }
}

impl<T> std::fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<T: Message> Streaming<T> {
    fn new(body: BodyReader, max: usize, encoding: Encoding, text: bool) -> Streaming<T> {
        Streaming {
            body,
            buf: kinetio_http_core::pool::take(),
            pos: 0,
            max,
            ended: false,
            encoding,
            plain: Vec::new(),
            text: text.then(Vec::new),
            _message: PhantomData,
        }
    }

    /// The next message, or `None` when the caller has sent them all.
    ///
    /// # Errors
    /// If the message is malformed or larger than the limit (before or
    /// after decompression), or the caller went away.
    pub async fn message(&mut self) -> Result<Option<T>, Status> {
        loop {
            let pending = self.buf.get(self.pos..).unwrap_or(&[]);
            if let Some((used, bytes)) =
                next_message(pending, self.max, self.encoding, &mut self.plain)?
            {
                let message = T::decode(bytes)
                    .map_err(|e| Status::internal(format!("malformed request message: {e}")));
                self.pos += used;
                return message.map(Some);
            }
            if self.ended {
                return if pending.is_empty() && self.text.as_ref().is_none_or(Vec::is_empty) {
                    Ok(None)
                } else {
                    Err(Status::internal("the request ended inside a message"))
                };
            }
            // Drop what has been decoded before making room for more.
            self.buf.drain(..self.pos.min(self.buf.len()));
            self.pos = 0;
            let into = self.text.as_mut().unwrap_or(&mut self.buf);
            match self.body.read(into).await {
                Ok(0) => self.ended = true,
                Ok(_) => {}
                Err(_) => return Err(Status::cancelled("the stream was reset")),
            }
            if let Some(text) = &mut self.text {
                let used = crate::base64::decode(text, &mut self.buf)
                    .map_err(|()| Status::internal("malformed base64 in the request"))?;
                text.drain(..used);
            }
        }
    }

    /// The one message of a call that takes a single request.
    async fn single(&mut self) -> Result<T, Status> {
        self.message()
            .await?
            .ok_or_else(|| Status::internal("the call needs a request message"))
    }
}

/// The response messages of a call that sends a stream of them.
pub struct Sink<'a, T> {
    out: &'a mut Out,
    _message: PhantomData<fn(T)>,
}

impl<T> std::fmt::Debug for Sink<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sink").finish_non_exhaustive()
    }
}

impl<T: Message> Sink<'_, T> {
    /// Send one message, waiting if the caller is reading slowly.
    ///
    /// # Errors
    /// If the caller went away; the handler should return.
    pub async fn send(&mut self, message: &T) -> Result<(), Status> {
        self.out.send(message).await
    }
}

/// One incoming call, handed to [`GrpcService::call`](crate::GrpcService::call).
/// Finish it with the method matching the call's shape.
pub struct Call<'a> {
    pub(crate) request: Request<'a>,
    pub(crate) body: BodyReader,
    pub(crate) out: &'a mut Out,
    pub(crate) max_message: usize,
    pub(crate) encoding: Encoding,
    pub(crate) text: bool,
}

impl std::fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("path", &self.request.path())
            .finish_non_exhaustive()
    }
}

impl<'a> Call<'a> {
    /// The call's metadata: the request headers.
    #[must_use]
    pub fn metadata(&self) -> Headers<'a> {
        self.request.headers()
    }

    /// The underlying HTTP request (without its body).
    #[must_use]
    pub fn request(&self) -> Request<'a> {
        self.request
    }

    /// One request, one response.
    ///
    /// # Errors
    /// The handler's error, or a failure to read or write.
    pub async fn unary<Req, Res, F>(self, handler: F) -> Result<(), Status>
    where
        Req: Message,
        Res: Message,
        F: AsyncFnOnce(Req) -> Result<Res, Status>,
    {
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding, self.text);
        let request = requests.single().await?;
        let reply = handler(request).await?;
        self.out.send(&reply).await
    }

    /// One request, a stream of responses.
    ///
    /// # Errors
    /// The handler's error, or a failure to read or write.
    pub async fn server_streaming<Req, Res, F>(self, handler: F) -> Result<(), Status>
    where
        Req: Message,
        Res: Message,
        F: AsyncFnOnce(Req, &mut Sink<'_, Res>) -> Result<(), Status>,
    {
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding, self.text);
        let request = requests.single().await?;
        let mut sink = Sink {
            out: self.out,
            _message: PhantomData,
        };
        handler(request, &mut sink).await
    }

    /// A stream of requests, one response.
    ///
    /// # Errors
    /// The handler's error, or a failure to read or write.
    pub async fn client_streaming<Req, Res, F>(self, handler: F) -> Result<(), Status>
    where
        Req: Message,
        Res: Message,
        F: AsyncFnOnce(&mut Streaming<Req>) -> Result<Res, Status>,
    {
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding, self.text);
        let reply = handler(&mut requests).await?;
        self.out.send(&reply).await
    }

    /// A stream of requests and a stream of responses, independent of each
    /// other.
    ///
    /// # Errors
    /// The handler's error, or a failure to read or write.
    pub async fn bidi<Req, Res, F>(self, handler: F) -> Result<(), Status>
    where
        Req: Message,
        Res: Message,
        F: AsyncFnOnce(&mut Streaming<Req>, &mut Sink<'_, Res>) -> Result<(), Status>,
    {
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding, self.text);
        let mut sink = Sink {
            out: self.out,
            _message: PhantomData,
        };
        handler(&mut requests, &mut sink).await
    }
}
