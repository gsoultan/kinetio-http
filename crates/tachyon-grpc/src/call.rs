//! One call: reading request messages and writing response messages.

use std::marker::PhantomData;

use tachyon_core::{HeaderList, Headers, Request, StatusCode};
use tachyon_protobuf::Message;
use tachyon_service::{BodyReader, ResponseWriter};

use crate::Status;

/// Length of the prefix before every message: a compression flag and a
/// big-endian length.
const PREFIX: usize = 5;

/// The response side of a call.
pub(crate) struct Out {
    response: ResponseWriter,
    started: bool,
    buf: Vec<u8>,
}

impl Out {
    pub(crate) fn new(response: ResponseWriter) -> Out {
        Out {
            response,
            started: false,
            buf: Vec::new(),
        }
    }

    fn head() -> HeaderList {
        let mut headers = HeaderList::new();
        let _ = headers.insert("content-type", "application/grpc");
        headers
    }

    async fn send<T: Message>(&mut self, message: &T) -> Result<(), Status> {
        if !self.started {
            self.started = true;
            self.response.send_head(StatusCode::OK, Out::head());
        }
        self.buf.clear();
        self.buf.resize(PREFIX, 0);
        message.encode(&mut self.buf);
        let len = u32::try_from(self.buf.len() - PREFIX)
            .map_err(|_| Status::resource_exhausted("response message too large"))?;
        if let Some(slot) = self.buf.get_mut(1..PREFIX) {
            slot.copy_from_slice(&len.to_be_bytes());
        }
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
            let mut headers = Out::head();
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
    _message: PhantomData<fn() -> T>,
}

impl<T> std::fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<T: Message> Streaming<T> {
    fn new(body: BodyReader, max: usize) -> Streaming<T> {
        Streaming {
            body,
            buf: Vec::new(),
            pos: 0,
            max,
            ended: false,
            _message: PhantomData,
        }
    }

    /// The next message, or `None` when the caller has sent them all.
    ///
    /// # Errors
    /// If the message is malformed, compressed, or larger than the limit,
    /// or the caller went away.
    pub async fn message(&mut self) -> Result<Option<T>, Status> {
        loop {
            let pending = self.buf.get(self.pos..).unwrap_or(&[]);
            if let Some((&[flag, l0, l1, l2, l3], rest)) = pending.split_first_chunk::<PREFIX>() {
                if flag != 0 {
                    return Err(Status::unimplemented(
                        "compressed messages are not supported",
                    ));
                }
                let len = u32::from_be_bytes([l0, l1, l2, l3]) as usize;
                if len > self.max {
                    return Err(Status::resource_exhausted(format!(
                        "message of {len} bytes is over the limit of {}",
                        self.max
                    )));
                }
                if let Some(bytes) = rest.get(..len) {
                    let message = T::decode(bytes)
                        .map_err(|e| Status::internal(format!("malformed request message: {e}")));
                    self.pos += PREFIX + len;
                    return message.map(Some);
                }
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
        let mut requests = Streaming::new(self.body, self.max_message);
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
        let mut requests = Streaming::new(self.body, self.max_message);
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
        let mut requests = Streaming::new(self.body, self.max_message);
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
        let mut requests = Streaming::new(self.body, self.max_message);
        let mut sink = Sink {
            out: self.out,
            _message: PhantomData,
        };
        handler(&mut requests, &mut sink).await
    }
}
