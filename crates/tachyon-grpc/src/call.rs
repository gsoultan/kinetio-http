//! One call: reading request messages and writing response messages.

use std::cell::RefCell;
use std::marker::PhantomData;

use tachyon_compress::{Deflater, InflateError};
use tachyon_core::{HeaderList, Headers, Request, StatusCode};
use tachyon_protobuf::Message;
use tachyon_service::{BodyReader, ResponseWriter};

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
    tachyon_compress::gunzip(bytes, plain, max).map_err(|error| match error {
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
            tachyon_compress::gzip(deflater, plain, buf);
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
    buf: Vec<u8>,
    plain: Vec<u8>,
}

impl Out {
    pub(crate) fn new(response: ResponseWriter) -> Out {
        Out {
            response,
            started: false,
            encoding: Encoding::Identity,
            buf: Vec::new(),
            plain: Vec::new(),
        }
    }

    /// Compress the response messages with `encoding`. Only before the
    /// first message.
    pub(crate) fn set_encoding(&mut self, encoding: Encoding) {
        self.encoding = encoding;
    }

    fn head(&self) -> HeaderList {
        let mut headers = HeaderList::new();
        let _ = headers.insert("content-type", "application/grpc");
        if self.encoding == Encoding::Gzip {
            let _ = headers.insert("grpc-encoding", "gzip");
        }
        let _ = headers.insert("grpc-accept-encoding", ACCEPT_ENCODING);
        headers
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
        self.response
            .write(&self.buf)
            .await
            .map_err(|_| Status::cancelled("the stream was reset"))
    }

    /// End the call with `status`: in the trailers if anything was sent,
    /// otherwise in a response that is only a head ("trailers-only").
    pub(crate) fn finish(self, status: &Status) {
        if self.started {
            let mut trailers = HeaderList::new();
            status.write(&mut trailers);
            self.response.finish(Some(trailers));
        } else {
            let mut headers = self.head();
            status.write(&mut headers);
            self.response.respond(StatusCode::OK, headers);
        }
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
    _message: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<T: Message> Streaming<T> {
    fn new(body: BodyReader, max: usize, encoding: Encoding) -> Streaming<T> {
        Streaming {
            body,
            buf: Vec::new(),
            pos: 0,
            max,
            ended: false,
            encoding,
            plain: Vec::new(),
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
                return if pending.is_empty() {
                    Ok(None)
                } else {
                    Err(Status::internal("the request ended inside a message"))
                };
            }
            // Drop what has been decoded before making room for more.
            self.buf.drain(..self.pos.min(self.buf.len()));
            self.pos = 0;
            match self.body.read(&mut self.buf).await {
                Ok(0) => self.ended = true,
                Ok(_) => {}
                Err(_) => return Err(Status::cancelled("the stream was reset")),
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
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding);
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
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding);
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
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding);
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
        let mut requests = Streaming::new(self.body, self.max_message, self.encoding);
        let mut sink = Sink {
            out: self.out,
            _message: PhantomData,
        };
        handler(&mut requests, &mut sink).await
    }
}
