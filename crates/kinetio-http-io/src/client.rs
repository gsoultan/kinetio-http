//! An HTTP/1.1 client on kinetio, over TCP or TLS, with connections kept
//! alive and reused.
//!
//! Like everything else on a thread-per-core runtime, a [`Client`]
//! belongs to the core that made it: make one per core and keep it.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::rc::Rc;
use std::time::{Duration, Instant};

use kinetio::net::TcpStream;
use kinetio_http_codec::h1::{
    encode_request_head, parse_response_head, ChunkDecoder, ResponseFraming, Url,
};
use kinetio_http_core::{HeaderList, Method, StatusCode, Version};

use crate::io::Io;
use crate::proxy::{Proxies, Proxy};
use crate::tls::{self, ClientConfig};

/// Least free space in a read buffer before a read.
const MIN_READ: usize = 16 * 1024;

/// Why a request failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientError {
    /// The URL is not an absolute `http` or `https` URL this client can
    /// use, or a header is invalid.
    InvalidRequest(&'static str),
    /// The host's name could not be resolved.
    Resolve(io::Error),
    /// No connection could be made.
    Connect(io::Error),
    /// The TLS handshake failed: most often a certificate that is not
    /// trusted or does not name the host. Without the `tls` feature,
    /// every `https` request fails with this.
    Tls(io::Error),
    /// The proxy would not connect to the server, and answered this.
    Proxy(StatusCode),
    /// The connection failed while the request was under way.
    Io(io::Error),
    /// The whole exchange took longer than the client's timeout.
    TimedOut,
    /// The server's response is not valid HTTP/1.1.
    InvalidResponse,
    /// The response body is larger than the client accepts.
    TooLarge,
    /// The server reset the HTTP/2 stream with this error code (RFC 9113
    /// section 7), or the connection under it failed.
    Reset(u32),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::InvalidRequest(why) => write!(f, "invalid request: {why}"),
            ClientError::Resolve(error) => write!(f, "could not resolve host: {error}"),
            ClientError::Connect(error) => write!(f, "could not connect: {error}"),
            ClientError::Tls(error) => write!(f, "TLS handshake failed: {error}"),
            ClientError::Proxy(status) => {
                write!(f, "the proxy refused with status {}", status.as_u16())
            }
            ClientError::Io(error) => write!(f, "connection failed: {error}"),
            ClientError::TimedOut => f.write_str("request timed out"),
            ClientError::InvalidResponse => f.write_str("invalid response"),
            ClientError::TooLarge => f.write_str("response too large"),
            ClientError::Reset(code) => write!(f, "stream reset with error code {code}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Resolve(error)
            | ClientError::Connect(error)
            | ClientError::Tls(error)
            | ClientError::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// A response, with its body read in full.
#[derive(Debug)]
pub struct ClientResponse {
    status: StatusCode,
    version: Version,
    headers: HeaderList,
    body: Vec<u8>,
}

impl ClientResponse {
    /// The status code.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The HTTP version the server answered with.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The headers, as the server sent them (less `content-encoding`
    /// and `content-length` when the client undid a gzip encoding).
    #[must_use]
    pub fn headers(&self) -> &HeaderList {
        &self.headers
    }

    /// The first value of header `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    /// The body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body as text, if it is UTF-8.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.body).ok()
    }

    /// Take the body.
    #[must_use]
    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

/// Settings for a [`Client`].
#[derive(Debug)]
#[must_use]
pub struct ClientBuilder {
    timeout: Duration,
    connect_timeout: Duration,
    idle_timeout: Duration,
    max_idle_per_host: usize,
    max_response: usize,
    max_head: usize,
    gzip: bool,
    tls: Option<ClientConfig>,
    proxies: Proxies,
}

impl ClientBuilder {
    /// The longest a whole request may take, from connecting to the end
    /// of the response. Default 30 s.
    pub fn timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.timeout = timeout;
        self
    }

    /// The longest connecting may take, TLS handshake included.
    /// Default 10 s.
    pub fn connect_timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.connect_timeout = timeout;
        self
    }

    /// How long an unused connection is kept for reuse. Default 60 s.
    pub fn idle_timeout(mut self, timeout: Duration) -> ClientBuilder {
        self.idle_timeout = timeout;
        self
    }

    /// Most unused connections kept for each server. Default 8; zero
    /// turns reuse off.
    pub fn max_idle_per_host(mut self, connections: usize) -> ClientBuilder {
        self.max_idle_per_host = connections;
        self
    }

    /// Largest response body accepted, after decompression. Default
    /// 16 MiB.
    pub fn max_response_size(mut self, bytes: usize) -> ClientBuilder {
        self.max_response = bytes;
        self
    }

    /// Ask for gzip-compressed responses and undo the compression.
    /// Default off.
    pub fn gzip(mut self, enabled: bool) -> ClientBuilder {
        self.gzip = enabled;
        self
    }

    /// Trust these roots for `https`, instead of the operating system's,
    /// which are otherwise loaded on the first `https` request.
    #[cfg(feature = "tls")]
    pub fn tls(mut self, config: ClientConfig) -> ClientBuilder {
        self.tls = Some(config);
        self
    }

    /// Reach servers through these proxies. Default none;
    /// [`Proxies::from_env`] takes them from the environment.
    pub fn proxies(mut self, proxies: Proxies) -> ClientBuilder {
        self.proxies = proxies;
        self
    }

    /// The client.
    #[must_use]
    pub fn build(self) -> Client {
        Client {
            inner: Rc::new(Inner {
                tls: RefCell::new(self.tls.clone()),
                pool: RefCell::new(HashMap::new()),
                settings: self,
            }),
        }
    }
}

/// Where a connection goes: scheme, host and port.
type Origin = (bool, String, u16);

/// A connection waiting to be reused.
struct Idle {
    io: Io,
    since: Instant,
}

struct Inner {
    settings: ClientBuilder,
    tls: RefCell<Option<ClientConfig>>,
    pool: RefCell<HashMap<Origin, Vec<Idle>>>,
}

/// An HTTP/1.1 client. Cloning it is cheap, and the clones share their
/// connections. It cannot be sent to another core.
///
/// ```no_run
/// # async fn demo() -> Result<(), kinetio_http_io::ClientError> {
/// use kinetio_http_io::Client;
///
/// let client = Client::new();
/// let response = client.get("http://127.0.0.1:8080/users/7").send().await?;
/// println!("{} {:?}", response.status(), response.text());
///
/// let created = client
///     .post("http://127.0.0.1:8080/users")
///     .header("content-type", "application/json")
///     .body(r#"{"name":"Ada"}"#)
///     .send()
///     .await?;
/// # let _ = created;
/// # Ok(())
/// # }
/// ```
///
/// Redirects are returned as they are, not followed.
#[derive(Clone)]
pub struct Client {
    inner: Rc<Inner>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("settings", &self.inner.settings)
            .finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        Client::new()
    }
}

impl Client {
    /// A client with the default settings.
    #[must_use]
    pub fn new() -> Client {
        Client::builder().build()
    }

    /// Settings for a client.
    pub fn builder() -> ClientBuilder {
        ClientBuilder {
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_idle_per_host: 8,
            max_response: 16 * 1024 * 1024,
            max_head: 64 * 1024,
            gzip: false,
            proxies: Proxies::none(),
            tls: None,
        }
    }

    /// A request with `method` to `url`.
    pub fn request(&self, method: Method, url: &str) -> RequestBuilder {
        RequestBuilder {
            client: self.clone(),
            method,
            url: url.to_owned(),
            headers: HeaderList::new(),
            body: Vec::new(),
            invalid: None,
        }
    }

    /// A `GET` request.
    pub fn get(&self, url: &str) -> RequestBuilder {
        self.request(Method::Get, url)
    }

    /// A `POST` request.
    pub fn post(&self, url: &str) -> RequestBuilder {
        self.request(Method::Post, url)
    }

    /// A `PUT` request.
    pub fn put(&self, url: &str) -> RequestBuilder {
        self.request(Method::Put, url)
    }

    /// A `DELETE` request.
    pub fn delete(&self, url: &str) -> RequestBuilder {
        self.request(Method::Delete, url)
    }

    /// Unused connections being kept, for all servers together.
    #[must_use]
    pub fn idle_connections(&self) -> usize {
        self.inner.pool.borrow().values().map(Vec::len).sum()
    }

    fn take_idle(&self, origin: &Origin) -> Option<Io> {
        let mut pool = self.inner.pool.borrow_mut();
        let idle = pool.get_mut(origin)?;
        let fresh = Instant::now()
            .checked_sub(self.inner.settings.idle_timeout)
            .unwrap_or_else(Instant::now);
        // The newest connection is the likeliest to still be open.
        while let Some(connection) = idle.pop() {
            if connection.since > fresh {
                return Some(connection.io);
            }
        }
        None
    }

    fn put_idle(&self, origin: Origin, io: Io) {
        let max = self.inner.settings.max_idle_per_host;
        let mut pool = self.inner.pool.borrow_mut();
        let idle = pool.entry(origin).or_default();
        if idle.len() < max {
            idle.push(Idle {
                io,
                since: Instant::now(),
            });
        }
    }

    fn tls_config(&self) -> Result<ClientConfig, ClientError> {
        let mut cached = self.inner.tls.borrow_mut();
        if let Some(config) = cached.as_ref() {
            return Ok(config.clone());
        }
        let config = tls::system()?;
        *cached = Some(config.clone());
        Ok(config)
    }

    async fn connect(&self, url: &Url<'_>) -> Result<Io, ClientError> {
        let tls = if url.secure {
            Some(self.tls_config()?)
        } else {
            None
        };
        let settings = &self.inner.settings;
        let limit = settings.connect_timeout;
        match settings.proxies.proxy_for(url.secure, url.host, url.port) {
            // Plain requests are handed to the proxy, not tunnelled.
            Some(proxy) if !url.secure => dial(proxy.host(), proxy.port(), None, None, limit).await,
            proxy => dial(url.host, url.port, tls.as_ref(), proxy, limit).await,
        }
    }
}

/// Connect to `host` on `port`, over TLS when `tls` is given and in a
/// tunnel through `proxy` when that is, within `limit`.
pub(crate) async fn dial(
    host: &str,
    port: u16,
    tls: Option<&ClientConfig>,
    proxy: Option<&Proxy>,
    limit: Duration,
) -> Result<Io, ClientError> {
    let connect = async {
        let (first_host, first_port) =
            proxy.map_or((host, port), |proxy| (proxy.host(), proxy.port()));
        let addrs = resolve(first_host, first_port).await?;
        // A name may resolve to addresses the server does not listen
        // on, `localhost` to `::1` before `127.0.0.1` for one: try
        // each in turn.
        let mut last = io::Error::from(io::ErrorKind::NotFound);
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(tcp) => {
                    connected = Some(tcp);
                    break;
                }
                Err(error) => last = error,
            }
        }
        let tcp = connected.ok_or(ClientError::Connect(last))?;
        let _ = tcp.set_nodelay(true);
        let tcp = match proxy {
            None => tcp,
            Some(proxy) => {
                let io = Io::Plain(tcp);
                proxy.tunnel(&io, host, port).await?;
                match io {
                    Io::Plain(tcp) => tcp,
                    #[cfg(any(unix, feature = "tls"))]
                    _ => return Err(ClientError::InvalidResponse),
                }
            }
        };
        match tls {
            None => Ok(Io::Plain(tcp)),
            #[cfg(not(feature = "tls"))]
            Some(config) => config.absent(),
            #[cfg(feature = "tls")]
            Some(config) => Io::tls_client(tcp, config, host)
                .await
                .map_err(ClientError::Tls),
        }
    };
    kinetio::time::timeout(limit, connect)
        .await
        .unwrap_or(Err(ClientError::TimedOut))
}

/// The addresses of `host`.
async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, ClientError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // Name lookups block, so they go to the blocking pool.
    let target = (host.to_owned(), port);
    let found =
        kinetio::spawn_blocking(move || target.to_socket_addrs().map(Iterator::collect::<Vec<_>>))
            .await;
    match found {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        Ok(_) => Err(ClientError::Resolve(io::ErrorKind::NotFound.into())),
        Err(error) => Err(ClientError::Resolve(error)),
    }
}

/// A request being put together. Nothing is sent until
/// [`RequestBuilder::send`].
#[derive(Debug)]
#[must_use = "a request does nothing until it is sent"]
pub struct RequestBuilder {
    client: Client,
    method: Method,
    url: String,
    headers: HeaderList,
    body: Vec<u8>,
    invalid: Option<&'static str>,
}

/// What became of one attempt at an exchange.
// Returned once per request and moved straight on; boxing the response
// would cost an allocation to save a copy.
#[allow(clippy::large_enum_variant)]
enum Attempt {
    Done(ClientResponse),
    /// A reused connection had been closed by the server before it read
    /// the request; trying again on a new one is safe.
    Stale,
    Failed(ClientError),
}

impl RequestBuilder {
    /// Add a header. An invalid name or value makes
    /// [`RequestBuilder::send`] fail.
    pub fn header(mut self, name: &str, value: &str) -> RequestBuilder {
        if self
            .headers
            .insert(name.to_owned(), value.to_owned())
            .is_err()
        {
            self.invalid = Some("invalid header");
        }
        self
    }

    /// Set the body.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> RequestBuilder {
        self.body = body.into();
        self
    }

    /// Send the request and read the whole response.
    ///
    /// A connection kept from an earlier request may turn out to have
    /// been closed by the server in the meantime; requests that are safe
    /// to repeat (every method but `POST` and `PATCH`) are then retried
    /// once on a new connection.
    ///
    /// # Errors
    /// See [`ClientError`].
    pub async fn send(self) -> Result<ClientResponse, ClientError> {
        if let Some(why) = self.invalid {
            return Err(ClientError::InvalidRequest(why));
        }
        let url = Url::parse(&self.url).ok_or(ClientError::InvalidRequest("unusable URL"))?;
        let settings = &self.client.inner.settings;
        let mut head = Vec::with_capacity(256 + self.body.len());
        let mut headers = self.headers;
        if settings.gzip && headers.get("accept-encoding").is_none() {
            let _ = headers.insert("accept-encoding", "gzip");
        }
        let authority = url.authority();
        // A proxy is told the whole URL of a plain request.
        let proxy = settings.proxies.proxy_for(url.secure, url.host, url.port);
        let proxy = proxy.filter(|_| !url.secure);
        let whole = proxy.map(|_| format!("http://{authority}{}", url.target));
        if let Some(value) = proxy.and_then(Proxy::authorization) {
            let _ = headers.insert("proxy-authorization", value.to_owned());
        }
        encode_request_head(
            &mut head,
            self.method,
            whole.as_deref().unwrap_or(url.target),
            &authority,
            &headers,
            self.body.len(),
        );
        head.extend_from_slice(&self.body);
        let request = head;
        let repeatable = !matches!(self.method, Method::Post | Method::Patch);
        let origin: Origin = (url.secure, url.host.to_ascii_lowercase(), url.port);
        let client = &self.client;

        let exchange = async {
            let mut retried = false;
            loop {
                let (io, reused) = match client.take_idle(&origin) {
                    Some(io) => (io, true),
                    None => (client.connect(&url).await?, false),
                };
                match exchange(client, &io, &request, self.method, reused).await {
                    (Attempt::Done(response), reusable) => {
                        if reusable {
                            client.put_idle(origin.clone(), io);
                        } else {
                            io.close().await;
                        }
                        return Ok(response);
                    }
                    (Attempt::Stale, _) if repeatable && !retried => retried = true,
                    (Attempt::Stale, _) => {
                        return Err(ClientError::Io(io::ErrorKind::ConnectionReset.into()))
                    }
                    (Attempt::Failed(error), _) => return Err(error),
                }
            }
        };
        kinetio::time::timeout(settings.timeout, exchange)
            .await
            .unwrap_or(Err(ClientError::TimedOut))
    }
}

/// Send `request` on `io` and read the response. Also says whether the
/// connection can be reused.
async fn exchange(
    client: &Client,
    io: &Io,
    request: &[u8],
    method: Method,
    reused: bool,
) -> (Attempt, bool) {
    let settings = &client.inner.settings;
    let (written, _) = io.write_all(request.to_vec()).await;
    if let Err(error) = written {
        let attempt = if reused {
            Attempt::Stale
        } else {
            Attempt::Failed(ClientError::Io(error))
        };
        return (attempt, false);
    }

    let mut buf = Vec::with_capacity(MIN_READ);
    let mut headers = HeaderList::new();
    // Read heads until a final one; interim (1xx) responses are skipped.
    let head = loop {
        let parsed =
            parse_response_head(&buf, settings.max_head, method == Method::Head, |n, v| {
                let _ = headers.insert(n.to_owned(), v.to_owned());
            });
        match parsed {
            Ok(Some(head)) if head.status.as_u16() < 200 && head.status.as_u16() != 101 => {
                buf.drain(..head.head_len);
                headers = HeaderList::new();
            }
            Ok(Some(head)) => break head,
            Ok(None) => {
                let nothing_yet = buf.is_empty();
                if let Err(error) = fill(io, &mut buf).await {
                    let attempt = if reused && nothing_yet {
                        Attempt::Stale
                    } else {
                        Attempt::Failed(ClientError::Io(error))
                    };
                    return (attempt, false);
                }
            }
            Err(_) => return (Attempt::Failed(ClientError::InvalidResponse), false),
        }
    };
    buf.drain(..head.head_len);

    let max = settings.max_response;
    let mut body = Vec::new();
    let mut reusable = head.keep_alive;
    let read = match head.framing {
        ResponseFraming::None => Ok(()),
        ResponseFraming::Length(n) if n > max => Err(ClientError::TooLarge),
        ResponseFraming::Length(n) => {
            let mut result = Ok(());
            while buf.len() < n {
                if let Err(error) = fill(io, &mut buf).await {
                    result = Err(ClientError::Io(error));
                    break;
                }
            }
            if result.is_ok() {
                body = buf.drain(..n).collect();
            }
            result
        }
        ResponseFraming::Chunked => {
            let mut decoder = ChunkDecoder::new();
            loop {
                let budget = (max + 1).saturating_sub(body.len());
                match decoder.decode(&buf, &mut body, budget) {
                    Ok(used) => {
                        buf.drain(..used);
                    }
                    Err(_) => break Err(ClientError::InvalidResponse),
                }
                if body.len() > max {
                    break Err(ClientError::TooLarge);
                }
                if decoder.is_done() {
                    break Ok(());
                }
                if let Err(error) = fill(io, &mut buf).await {
                    break Err(ClientError::Io(error));
                }
            }
        }
        ResponseFraming::UntilClose => {
            reusable = false;
            loop {
                if buf.len() > max {
                    break Err(ClientError::TooLarge);
                }
                let mut chunk = std::mem::take(&mut buf);
                chunk.reserve(MIN_READ);
                let (result, chunk) = io.read(chunk).await;
                buf = chunk;
                match result {
                    Ok(0) => {
                        body = std::mem::take(&mut buf);
                        break Ok(());
                    }
                    Ok(_) => {}
                    Err(error) => break Err(ClientError::Io(error)),
                }
            }
        }
    };
    if let Err(error) = read {
        return (Attempt::Failed(error), false);
    }
    // Bytes beyond the response were never asked for.
    reusable &= buf.is_empty() && head.status != StatusCode::SWITCHING_PROTOCOLS;

    if settings.gzip
        && headers
            .get("content-encoding")
            .is_some_and(|coding| coding.trim().eq_ignore_ascii_case("gzip"))
    {
        let mut plain = Vec::with_capacity(body.len() * 4);
        if kinetio_http_compress::gunzip(&body, &mut plain, max).is_err() {
            return (Attempt::Failed(ClientError::InvalidResponse), false);
        }
        body = plain;
        let mut kept = HeaderList::new();
        for (name, value) in headers.iter() {
            let stale = name.eq_ignore_ascii_case("content-encoding")
                || name.eq_ignore_ascii_case("content-length");
            if !stale {
                let _ = kept.insert(name.to_owned(), value.to_owned());
            }
        }
        headers = kept;
    }

    let response = ClientResponse {
        status: head.status,
        version: head.version,
        headers,
        body,
    };
    (Attempt::Done(response), reusable)
}

/// Read more of the response into `buf`. The end of the connection is
/// an error here: the response is not complete.
pub(crate) async fn fill(io: &Io, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut chunk = std::mem::take(buf);
    if chunk.capacity() - chunk.len() < MIN_READ {
        chunk.reserve(MIN_READ);
    }
    let (result, chunk) = io.read(chunk).await;
    *buf = chunk;
    match result {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}
