//! One call: reading request messages and writing response messages.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::time::Duration;

use kinetio_http_compress::{Deflater, InflateError};
use kinetio_http_core::{pool, HeaderList, Headers, Queue, Request, StatusCode};
use kinetio_http_protobuf::{json, DecodeError, Message, Reader};
use kinetio_http_service::{BodyReader, ResponseWriter};

use crate::context::{Context, ResponseMetadata};
use crate::silence::Silence;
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

/// How messages are written: protobuf's binary format or its JSON mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Proto,
    Json,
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
    /// Connect, unary: the body is the message itself, and errors are
    /// HTTP statuses with a JSON body.
    ConnectUnary,
    /// Connect, streaming: messages in envelopes, and an end-of-stream
    /// envelope holding the status as JSON.
    ConnectStream,
}

/// The media type of `value` without parameters, and whether its
/// parameters are only ones that change nothing (`charset=utf-8`).
fn media_type(value: &str) -> (&str, bool) {
    match value.split_once(';') {
        None => (value.trim(), true),
        Some((media, params)) => {
            let plain = params.split(';').all(|p| {
                let p = p.trim();
                p.is_empty() || p.eq_ignore_ascii_case("charset=utf-8")
            });
            (media.trim(), plain)
        }
    }
}

impl Protocol {
    /// The protocol and message format a request's `content-type` names,
    /// if it is one of these.
    pub(crate) fn from_content_type(value: &str) -> Option<(Protocol, Format)> {
        let (media, plain) = media_type(value);
        let format = |suffix: &str| match suffix {
            "" | "+proto" => Some(Format::Proto),
            "+json" => Some(Format::Json),
            _ => None,
        };
        if let Some(rest) = media.strip_prefix("application/grpc-web-text") {
            return Some((Protocol::WebText, format(rest)?));
        }
        if let Some(rest) = media.strip_prefix("application/grpc-web") {
            return Some((Protocol::Web, format(rest)?));
        }
        if let Some(rest) = media.strip_prefix("application/grpc") {
            return Some((Protocol::Grpc, format(rest)?));
        }
        if !plain {
            return None;
        }
        match media {
            "application/connect+proto" => Some((Protocol::ConnectStream, Format::Proto)),
            "application/connect+json" => Some((Protocol::ConnectStream, Format::Json)),
            "application/proto" => Some((Protocol::ConnectUnary, Format::Proto)),
            "application/json" => Some((Protocol::ConnectUnary, Format::Json)),
            _ => None,
        }
    }

    fn content_type(self, format: Format) -> &'static str {
        match (self, format) {
            (Protocol::Grpc, Format::Proto) => "application/grpc",
            (Protocol::Grpc, Format::Json) => "application/grpc+json",
            (Protocol::Web, Format::Proto) => "application/grpc-web+proto",
            (Protocol::Web, Format::Json) => "application/grpc-web+json",
            (Protocol::WebText, Format::Proto) => "application/grpc-web-text+proto",
            (Protocol::WebText, Format::Json) => "application/grpc-web-text+json",
            (Protocol::ConnectUnary, Format::Proto) => "application/proto",
            (Protocol::ConnectUnary, Format::Json) => "application/json",
            (Protocol::ConnectStream, Format::Proto) => "application/connect+proto",
            (Protocol::ConnectStream, Format::Json) => "application/connect+json",
        }
    }

    /// Whether this is one of the Connect protocols.
    pub(crate) fn is_connect(self) -> bool {
        matches!(self, Protocol::ConnectUnary | Protocol::ConnectStream)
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
    frame_message_as(message, Format::Proto, gzip, buf, plain)
}

/// Append `message` to `buf` in `format`.
fn encode_as<T: Message>(message: &T, format: Format, buf: &mut Vec<u8>) {
    match format {
        Format::Proto => message.encode(buf),
        Format::Json => message.encode_json(buf),
    }
}

/// Compress `buf[start..]` with gzip in place, if it is long enough to
/// gain from it. Returns whether it did.
fn gzip_tail(buf: &mut Vec<u8>, start: usize, plain: &mut Vec<u8>) -> bool {
    if buf.len().saturating_sub(start) < MIN_COMPRESS {
        return false;
    }
    plain.clear();
    plain.extend_from_slice(buf.get(start..).unwrap_or(&[]));
    buf.truncate(start);
    DEFLATER.with_borrow_mut(|deflater| {
        let deflater = deflater.get_or_insert_with(Deflater::new);
        kinetio_http_compress::gzip(deflater, plain, buf);
    });
    plain.clear();
    pool::trim(plain);
    true
}

/// [`frame_message`] in either format.
pub(crate) fn frame_message_as<T: Message>(
    message: &T,
    format: Format,
    gzip: bool,
    buf: &mut Vec<u8>,
    plain: &mut Vec<u8>,
) -> Result<(), Status> {
    let start = buf.len();
    buf.resize(start + PREFIX, 0);
    encode_as(message, format, buf);
    if gzip && gzip_tail(buf, start + PREFIX, plain) {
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
    format: Format,
    /// The origin browser responses allow, if any.
    cors: Option<&'static str>,
    /// Connect unary: the response message is held in `buf` until the
    /// call ends, since an error replaces it with another status.
    held: bool,
    buf: Vec<u8>,
    plain: Vec<u8>,
    text: Vec<u8>,
}

impl Out {
    pub(crate) fn new(
        response: ResponseWriter,
        protocol: Protocol,
        format: Format,
        cors: Option<&'static str>,
    ) -> Out {
        Out {
            response,
            started: false,
            encoding: Encoding::Identity,
            protocol,
            format,
            cors,
            held: false,
            buf: pool::take(),
            plain: Vec::new(),
            text: Vec::new(),
        }
    }

    /// Compress the response messages with `encoding`. Only before the
    /// first message.
    pub(crate) fn set_encoding(&mut self, encoding: Encoding) {
        self.encoding = encoding;
    }

    fn cors(
        &self,
        headers: &mut HeaderList,
        meta: &ResponseMetadata,
        expose: &'static str,
        trailer_prefix: Option<&str>,
    ) {
        if let (Some(origin), false) = (self.cors, self.protocol == Protocol::Grpc) {
            let _ = headers.insert("access-control-allow-origin", origin);
            let _ = headers.insert(
                "access-control-expose-headers",
                meta.expose(expose, trailer_prefix),
            );
        }
    }

    /// The response head: the protocol's headers, then the handler's.
    fn head(&self, meta: &ResponseMetadata) -> HeaderList {
        let mut headers = HeaderList::new();
        let _ = headers.insert("content-type", self.protocol.content_type(self.format));
        let gzip = self.encoding == Encoding::Gzip;
        match self.protocol {
            Protocol::ConnectStream => {
                if gzip {
                    let _ = headers.insert("connect-content-encoding", "gzip");
                }
                let _ = headers.insert("connect-accept-encoding", ACCEPT_ENCODING);
            }
            // The unary head is written in `finish`, which knows whether
            // the body ended up compressed.
            Protocol::ConnectUnary => {
                let _ = headers.insert("accept-encoding", ACCEPT_ENCODING);
            }
            Protocol::Grpc | Protocol::Web | Protocol::WebText => {
                if gzip {
                    let _ = headers.insert("grpc-encoding", "gzip");
                }
                let _ = headers.insert("grpc-accept-encoding", ACCEPT_ENCODING);
            }
        }
        let expose = if self.protocol.is_connect() {
            "content-encoding, connect-content-encoding, connect-accept-encoding"
        } else {
            "grpc-status, grpc-message, grpc-encoding, grpc-status-details-bin"
        };
        self.cors(&mut headers, meta, expose, None);
        meta.send_headers(&mut headers);
        headers
    }

    /// Write `self.buf` as body bytes, in base64 for gRPC-Web text.
    async fn write_buf(&mut self) -> Result<(), Status> {
        let bytes = if self.protocol == Protocol::WebText {
            self.text.clear();
            crate::base64::encode(&self.buf, &mut self.text);
            self.buf.clear();
            pool::trim(&mut self.buf);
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

    async fn send<T: Message>(
        &mut self,
        message: &T,
        meta: &ResponseMetadata,
    ) -> Result<(), Status> {
        if self.protocol == Protocol::ConnectUnary {
            if self.held {
                return Err(Status::internal(
                    "a unary Connect call cannot send more than one response",
                ));
            }
            self.held = true;
            self.buf.clear();
            encode_as(message, self.format, &mut self.buf);
            return Ok(());
        }
        if !self.started {
            self.started = true;
            self.response.send_head(StatusCode::OK, self.head(meta));
        }
        self.buf.clear();
        frame_message_as(
            message,
            self.format,
            self.encoding == Encoding::Gzip,
            &mut self.buf,
            &mut self.plain,
        )?;
        self.write_buf().await
    }

    /// End the call with `status`: in the trailers if anything was sent,
    /// otherwise in a response that is only a head ("trailers-only").
    /// gRPC-Web has no HTTP trailers: they are a last frame of the body,
    /// flagged 0x80, holding the fields as HTTP/1.1 header lines. Connect
    /// streams end with an envelope flagged 0x02 holding the status as
    /// JSON; Connect unary calls answer with the message, or with an HTTP
    /// status and the error as JSON.
    ///
    /// The handler's trailers go wherever the status does.
    pub(crate) async fn finish(mut self, status: &Status, meta: &ResponseMetadata) {
        match self.protocol {
            Protocol::ConnectUnary => {
                if self.finish_unary(status, meta).await {
                    self.response.finish(None);
                }
            }
            Protocol::ConnectStream => {
                if !self.started {
                    self.started = true;
                    self.response.send_head(StatusCode::OK, self.head(meta));
                }
                self.buf.clear();
                self.buf.extend_from_slice(&[0x02, 0, 0, 0, 0]);
                crate::connect::end_stream_json(status, meta, &mut self.buf);
                let len = u32::try_from(self.buf.len() - PREFIX).unwrap_or(0);
                if let Some(slot) = self.buf.get_mut(1..PREFIX) {
                    slot.copy_from_slice(&len.to_be_bytes());
                }
                if self.write_buf().await.is_ok() {
                    self.response.finish(None);
                }
            }
            Protocol::Web | Protocol::WebText if self.started => {
                let mut trailers = HeaderList::new();
                meta.append_trailers(&mut trailers, "");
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
            }
            _ if self.started => {
                let mut trailers = HeaderList::new();
                meta.append_trailers(&mut trailers, "");
                status.write(&mut trailers);
                self.response.finish(Some(trailers));
            }
            _ => {
                let mut headers = self.head(meta);
                meta.append_trailers(&mut headers, "");
                status.write(&mut headers);
                self.response.respond(StatusCode::OK, headers);
            }
        }
        pool::give(std::mem::take(&mut self.buf));
    }

    /// The whole response to a unary Connect call, head and body queued
    /// together so they leave in one write. Returns whether the body was
    /// taken, so the response can be finished.
    async fn finish_unary(&mut self, status: &Status, meta: &ResponseMetadata) -> bool {
        let missing;
        let status = if status.code() == crate::Code::Ok && !self.held {
            missing = Status::internal("the handler sent no response message");
            &missing
        } else {
            status
        };
        let mut headers = HeaderList::new();
        let http = if status.code() == crate::Code::Ok {
            let _ = headers.insert("content-type", self.protocol.content_type(self.format));
            if self.encoding == Encoding::Gzip && gzip_tail(&mut self.buf, 0, &mut self.plain) {
                let _ = headers.insert("content-encoding", "gzip");
            }
            StatusCode::OK
        } else {
            let _ = headers.insert("content-type", "application/json");
            self.buf.clear();
            crate::connect::error_json(status, &mut self.buf);
            crate::connect::http_status(status.code())
        };
        let _ = headers.insert("accept-encoding", ACCEPT_ENCODING);
        self.cors(
            &mut headers,
            meta,
            "content-encoding, connect-content-encoding, connect-accept-encoding",
            Some("trailer-"),
        );
        meta.send_headers(&mut headers);
        meta.append_trailers(&mut headers, "trailer-");
        self.response.send_head(http, headers);
        self.write_buf().await.is_ok()
    }
}

/// How the request messages of a call arrive.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Inbound {
    /// The largest message accepted, before and after decompression.
    pub(crate) max: usize,
    /// The most memory a message's lists and maps may take, if the service
    /// says so itself.
    pub(crate) memory: Option<usize>,
    /// How long the caller may send nothing while a message is awaited.
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) encoding: Encoding,
    pub(crate) format: Format,
    /// gRPC-Web text: the body is base64.
    pub(crate) text: bool,
    /// Connect unary: the whole body is one message, without a prefix.
    pub(crate) bare: bool,
    /// Report malformed messages as Connect does (`invalid_argument`)
    /// rather than as gRPC does (`internal`).
    pub(crate) connect: bool,
}

/// Decode one request message as `inbound` says.
fn decode<T: Message>(inbound: Inbound, bytes: &[u8]) -> Result<T, Status> {
    match inbound.format {
        Format::Proto => decode_proto(bytes, inbound.memory).map_err(|error| match error {
            DecodeError::Memory => too_many_items(),
            _ => malformed(inbound, &error),
        }),
        Format::Json if !T::HAS_JSON => Err(Status::unimplemented(
            "this method's messages have no JSON mapping",
        )),
        Format::Json => decode_json(bytes, inbound.memory).map_err(|error| match error.kind() {
            json::ErrorKind::Memory => too_many_items(),
            _ => malformed(inbound, &error),
        }),
    }
}

/// Decode a message whose lists and maps may take up to `memory` bytes, or
/// what [`Message::decode`] allows.
fn decode_proto<T: Message>(bytes: &[u8], memory: Option<usize>) -> Result<T, DecodeError> {
    let Some(memory) = memory else {
        return T::decode(bytes);
    };
    let mut message = T::default();
    message.merge(&mut Reader::new(bytes).with_memory(memory))?;
    Ok(message)
}

/// [`decode_proto`] for a message in JSON.
fn decode_json<T: Message>(bytes: &[u8], memory: Option<usize>) -> Result<T, json::Error> {
    let Some(memory) = memory else {
        return T::decode_json(bytes);
    };
    let mut message = T::default();
    let mut parser = json::Parser::new(bytes).with_memory(memory);
    message.merge_json(&mut parser)?;
    parser.finish()?;
    Ok(message)
}

fn malformed(inbound: Inbound, error: &dyn std::error::Error) -> Status {
    let text = format!("malformed request message: {error}");
    if inbound.connect {
        Status::invalid_argument(text)
    } else {
        Status::internal(text)
    }
}

fn too_many_items() -> Status {
    Status::resource_exhausted(
        "the lists in the request take too much memory; send fewer items at a time",
    )
}

/// The request messages of a call, read as they arrive.
pub struct Streaming<T> {
    body: BodyReader,
    /// What has arrived and not been decoded yet.
    queue: Queue,
    ended: bool,
    inbound: Inbound,
    /// For a bare message: whether it has been read.
    taken: bool,
    plain: Vec<u8>,
    /// For gRPC-Web text: base64 read but not yet decoded.
    text: Option<Vec<u8>>,
    silence: Silence,
    _message: PhantomData<fn() -> T>,
}

impl<T> Drop for Streaming<T> {
    fn drop(&mut self) {
        pool::give(std::mem::take(&mut self.queue).into_buffer());
    }
}

impl<T> std::fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<T: Message> Streaming<T> {
    fn new(body: BodyReader, inbound: Inbound, prefill: Option<Vec<u8>>) -> Streaming<T> {
        let ended = prefill.is_some();
        Streaming {
            body,
            queue: prefill.unwrap_or_else(pool::take).into(),
            ended,
            inbound,
            taken: false,
            plain: Vec::new(),
            text: inbound.text.then(Vec::new),
            silence: Silence::new(inbound.read_timeout),
            _message: PhantomData,
        }
    }

    /// Give up on a caller that sends nothing at all for this long while
    /// [`message`](Self::message) waits for it: the wait then ends with
    /// `DEADLINE_EXCEEDED`. `None` waits for as long as the call lives, which
    /// is what happens unless [`Routes::read_timeout`](crate::Routes::read_timeout)
    /// says otherwise.
    ///
    /// Every byte counts, not only a whole message. A large one over a slow
    /// line may take many times as long, and yet a caller that has gone
    /// silent is noticed, between two messages or in the middle of one. A
    /// time limit around `message` cannot tell the two apart. The time
    /// between two waits does not count, and a wait that is given up goes
    /// on with the next.
    pub fn set_read_timeout(&mut self, limit: Option<Duration>) {
        self.silence = Silence::new(limit);
    }

    /// A Connect unary request: the whole body, which is one message.
    async fn bare(&mut self) -> Result<Option<T>, Status> {
        if self.taken {
            return Ok(None);
        }
        let max = self.inbound.max;
        let too_large =
            || Status::resource_exhausted(format!("the request is over the limit of {max} bytes"));
        while !self.ended {
            if self.queue.len() > max {
                return Err(too_large());
            }
            let read = self.body.read(self.queue.back());
            match self.silence.until(read).await? {
                Ok(0) => self.ended = true,
                Ok(_) => {}
                Err(_) => return Err(Status::cancelled("the stream was reset")),
            }
        }
        self.taken = true;
        let body = std::mem::take(&mut self.queue).into_buffer();
        if body.len() > max {
            return Err(too_large());
        }
        let message = if self.inbound.encoding == Encoding::Gzip {
            let mut plain = Vec::new();
            match kinetio_http_compress::gunzip(&body, &mut plain, max) {
                Ok(_) => decode(self.inbound, &plain),
                Err(InflateError::TooLarge) => Err(Status::resource_exhausted(format!(
                    "the request is over the limit of {max} bytes once decompressed"
                ))),
                Err(_) => Err(Status::invalid_argument("corrupt compressed request")),
            }
        } else {
            decode(self.inbound, &body)
        };
        pool::give(body);
        message.map(Some)
    }

    /// The next message, or `None` when the caller has sent them all.
    ///
    /// # Errors
    /// If the message is malformed or larger than the limit (before or
    /// after decompression), or the caller went away or has been silent for
    /// [too long](Self::set_read_timeout).
    pub async fn message(&mut self) -> Result<Option<T>, Status> {
        if self.inbound.bare {
            return self.bare().await;
        }
        loop {
            let pending = self.queue.bytes();
            let inbound = self.inbound;
            if let Some((used, bytes)) =
                next_message(pending, inbound.max, inbound.encoding, &mut self.plain)?
            {
                let message = decode(inbound, bytes);
                // Before the handler gets the message: it may take its time.
                self.queue.consume(used);
                self.plain.clear();
                pool::trim(&mut self.plain);
                return message.map(Some);
            }
            if self.ended {
                return if pending.is_empty() && self.text.as_ref().is_none_or(Vec::is_empty) {
                    Ok(None)
                } else {
                    Err(Status::internal("the request ended inside a message"))
                };
            }
            let into = self.text.as_mut().unwrap_or_else(|| self.queue.back());
            match self.silence.until(self.body.read(into)).await? {
                Ok(0) => self.ended = true,
                Ok(_) => {}
                Err(_) => return Err(Status::cancelled("the stream was reset")),
            }
            if let Some(text) = &mut self.text {
                let used = crate::base64::decode(text, self.queue.back())
                    .map_err(|()| Status::internal("malformed base64 in the request"))?;
                text.drain(..used);
                pool::trim(text);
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
    meta: &'a ResponseMetadata,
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
        self.out.send(message, self.meta).await
    }
}

/// One incoming call, handed to [`GrpcService::call`](crate::GrpcService::call).
/// Finish it with the method matching the call's shape.
pub struct Call<'a> {
    pub(crate) request: Request<'a>,
    pub(crate) body: BodyReader,
    pub(crate) out: &'a mut Out,
    pub(crate) inbound: Inbound,
    /// The request message of a Connect GET, from the query string.
    pub(crate) prefill: Option<Vec<u8>>,
    pub(crate) meta: &'a ResponseMetadata,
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

    /// The call's context: its request, and the response headers and
    /// trailers the handler adds. Take it before finishing the call with
    /// one of the methods below; it outlives them.
    #[must_use]
    pub fn context(&self) -> Context<'a> {
        Context::new(self.request, self.meta)
    }

    /// Accept request messages of at most `bytes`, if that is less than
    /// [`Routes::max_message_size`](crate::Routes::max_message_size) says.
    /// Nothing of the body is read before the call is finished with one of
    /// the methods below, so a service can decide from the headers how much
    /// memory a caller may use.
    #[must_use]
    pub fn max_message_size(mut self, bytes: usize) -> Call<'a> {
        self.inbound.max = self.inbound.max.min(bytes);
        self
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
        let mut requests = Streaming::new(self.body, self.inbound, self.prefill);
        let request = requests.single().await?;
        let reply = handler(request).await?;
        self.out.send(&reply, self.meta).await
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
        let mut requests = Streaming::new(self.body, self.inbound, self.prefill);
        let request = requests.single().await?;
        let mut sink = Sink {
            out: self.out,
            meta: self.meta,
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
        let mut requests = Streaming::new(self.body, self.inbound, self.prefill);
        let reply = handler(&mut requests).await?;
        self.out.send(&reply, self.meta).await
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
        let mut requests = Streaming::new(self.body, self.inbound, self.prefill);
        let mut sink = Sink {
            out: self.out,
            meta: self.meta,
            _message: PhantomData,
        };
        handler(&mut requests, &mut sink).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::future::Future;
    use std::pin::pin;
    use std::task::{Poll, Waker};

    use kinetio_http_protobuf::{field, Plain, WireType};
    use kinetio_http_service::stream::exchange;

    use super::*;

    #[derive(Default)]
    struct Text(String);

    impl Message for Text {
        fn encode(&self, out: &mut Vec<u8>) {
            field::encode_single::<Plain, _>(1, &self.0, out);
        }

        fn merge_field(
            &mut self,
            tag: u32,
            wire: WireType,
            reader: &mut Reader<'_>,
        ) -> Result<(), DecodeError> {
            match tag {
                1 => field::merge_single::<Plain, _>(&mut self.0, wire, reader),
                _ => reader.skip(wire),
            }
        }
    }

    /// A message that came while the handler was busy waits as a whole.
    /// Once the handler has it, its bytes take no memory any more.
    #[test]
    fn a_large_message_leaves_no_room_behind() {
        const LARGE: usize = 8 << 20;
        let mut framed = Vec::new();
        let message = Text("x".repeat(LARGE));
        frame_message(&message, false, &mut framed, &mut Vec::new()).unwrap();
        for text in [false, true] {
            let inbound = Inbound {
                max: 2 * LARGE,
                memory: None,
                read_timeout: None,
                encoding: Encoding::Identity,
                format: Format::Proto,
                text,
                bare: false,
                connect: false,
            };
            let (body, _response, transport) = exchange();
            let mut requests = Streaming::<Text>::new(body, inbound, None);
            transport.deliver(|buf| {
                if text {
                    crate::base64::encode(&framed, buf);
                } else {
                    buf.extend_from_slice(&framed);
                }
            });
            let mut cx = std::task::Context::from_waker(Waker::noop());
            let Poll::Ready(Ok(Some(got))) = pin!(requests.message()).poll(&mut cx) else {
                panic!("the message is there");
            };
            assert_eq!(got.0.len(), LARGE);
            let text = requests.text.as_ref().map_or(0, Vec::capacity);
            let held = (requests.queue.capacity(), text);
            assert!(held.0 <= 1 << 20 && held.1 <= 1 << 20, "{held:?}");
        }
    }
}
