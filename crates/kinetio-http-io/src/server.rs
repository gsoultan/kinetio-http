use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::{pin, Pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use kinetio::net::TcpListener;
#[cfg(feature = "http3")]
use kinetio::net::UdpSocket;
#[cfg(unix)]
use kinetio::net::UnixListener;
use kinetio::sync::mpsc;
use kinetio::time::Sleep;
use kinetio_http_service::Service;
#[cfg(feature = "tls")]
use kinetio_http_tls::ServerConfig as TlsConfig;

use crate::balance::{Balance, Load, Moved, Seat};
use crate::conn;
use crate::io::Io;
use crate::limit::{ConnectionLimit, Over, Place};

/// Without TLS no value of this exists, and every connection is plain.
#[cfg(not(feature = "tls"))]
#[derive(Debug)]
enum TlsConfig {}

/// How often an accept loop checks its [`Shutdown`] handle.
const SHUTDOWN_POLL: Duration = Duration::from_millis(100);

/// How long a shutdown waits for the first request of a connection that was
/// just accepted. Its client has no other answer to go by: unlike one that
/// reuses a connection, it may not simply try again.
const FIRST_REQUEST_GRACE: Duration = Duration::from_secs(1);

/// Pause after `accept` fails, for example when out of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Limits and timeouts for a server.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Config {
    /// Most bytes in a request line plus headers. Default 16 KiB.
    pub max_head_size: usize,
    /// Most bytes in a request body. Default 1 MiB.
    pub max_body_size: usize,
    /// How long an idle keep-alive connection may wait for its next
    /// request. Default 75 s.
    pub keep_alive_timeout: Duration,
    /// How long a client may take for the TLS handshake, before its first
    /// request. Default 10 s.
    pub handshake_timeout: Duration,
    /// How long a client may take to send one whole request, from its first
    /// byte. A client that makes no progress reading a response for this
    /// long is disconnected too; one that takes less than about 64 KiB in
    /// that time may be. Over HTTP/2 a client that reads other responses
    /// meanwhile only loses the one, and over HTTP/3 always. How long the
    /// body of a streamed request takes is the handler's to limit. Default
    /// 30 s.
    pub request_timeout: Duration,
    /// How long shutdown waits for requests in flight. Default 5 s.
    pub shutdown_grace: Duration,
    /// Initial size of each connection's read buffer. Default 8 KiB.
    pub read_buffer_size: usize,
    /// Most requests in progress at once on one HTTP/2 connection; more
    /// are refused and retried by the client. Default 100.
    pub max_concurrent_streams: u32,
    /// How long an idle core polls for new work before it sleeps, when
    /// its recent idle spells were that short. Polling answers the next
    /// request sooner than a wake-up would, at the cost of CPU time spent
    /// waiting; zero never polls. Default 50 µs (kinetio's default).
    pub idle_spin: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_head_size: 16 * 1024,
            max_body_size: 1024 * 1024,
            keep_alive_timeout: Duration::from_secs(75),
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            shutdown_grace: Duration::from_secs(5),
            read_buffer_size: 8 * 1024,
            max_concurrent_streams: 100,
            idle_spin: Duration::from_micros(50),
        }
    }
}

/// Asks a running server to stop. Cloneable and usable from any thread.
#[derive(Clone, Debug, Default)]
pub struct Shutdown(Arc<AtomicBool>);

impl Shutdown {
    /// A handle that has not been triggered.
    #[must_use]
    pub fn new() -> Shutdown {
        Shutdown::default()
    }

    /// Stop accepting connections, let requests in flight finish (up to
    /// [`Config::shutdown_grace`]), then return from `serve`.
    pub fn shutdown(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether [`Shutdown::shutdown`] has been called.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Per-core state shared by the accept loop and its connections.
#[derive(Default)]
pub(crate) struct CoreState {
    /// Requests currently being handled or answered.
    pub(crate) busy: Cell<usize>,
    /// Connections whose first request has not come yet.
    pub(crate) fresh: Cell<usize>,
    /// Set once shutdown starts; connections then close after their
    /// current response.
    pub(crate) draining: Cell<bool>,
    /// For handing connections to other cores.
    pub(crate) seat: Option<Seat>,
}

/// An HTTP server that runs one copy of the application per core.
#[derive(Debug)]
#[must_use = "a server does nothing until `serve` is called"]
pub struct Server {
    addr: SocketAddr,
    workers: usize,
    config: Config,
    shutdown: Option<Shutdown>,
    tls: Option<Arc<TlsConfig>>,
    steer: bool,
    balance: bool,
    limit: Option<ConnectionLimit>,
    #[cfg(feature = "http3")]
    http3: bool,
}

impl Server {
    /// Prepare a server for `addr`. The sockets are bound by
    /// [`Server::serve`], one per core.
    ///
    /// # Errors
    /// If `addr` does not resolve to an address.
    pub fn bind(addr: impl ToSocketAddrs) -> io::Result<Server> {
        let addr = addr.to_socket_addrs()?.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "address resolved to nothing")
        })?;
        Ok(Server {
            addr,
            workers: std::thread::available_parallelism().map_or(1, usize::from),
            config: Config::default(),
            shutdown: None,
            tls: None,
            steer: false,
            balance: false,
            limit: None,
            #[cfg(feature = "http3")]
            http3: false,
        })
    }

    /// Number of cores to run on. Defaults to all available; at least 1.
    ///
    /// New connections are spread over the cores: by the kernel on Linux and
    /// FreeBSD, by a hash of their addresses, and by kinetio on macOS. HTTP/3
    /// runs on one core everywhere (see `with_http3`).
    pub fn workers(mut self, workers: usize) -> Server {
        self.workers = workers.max(1);
        self
    }

    /// Replace the limits and timeouts.
    pub fn config(mut self, config: Config) -> Server {
        self.config = config;
        self
    }

    /// Serve TLS 1.3 with this certificate and key. Set the
    /// configuration's ALPN protocols to `h2` and `http/1.1` so that
    /// clients can choose HTTP/2.
    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, tls: Arc<TlsConfig>) -> Server {
        self.tls = Some(tls);
        self
    }

    /// Also serve HTTP/3, over QUIC on the UDP port of the same number.
    /// It needs the certificate given to [`Server::with_tls`].
    ///
    /// HTTP/3 is served from the first core only, since kinetio cannot
    /// yet share one UDP port between cores. Browsers move to HTTP/3
    /// when a response over TCP carries an `alt-svc` header naming it,
    /// such as `h3=":443"`.
    #[cfg(feature = "http3")]
    pub fn with_http3(mut self) -> Server {
        self.http3 = true;
        self
    }

    /// Give each connection to the core whose CPU receives its packets,
    /// instead of to one chosen by a hash of its addresses. Off by default.
    ///
    /// It saves handing every request from one CPU to another, but only if
    /// the network card spreads its receive queues over the CPUs the
    /// server runs on. **It does harm if it does not:** when all packets
    /// arrive on one CPU, that core gets every connection. Look at
    /// `/proc/interrupts` first, and measure.
    ///
    /// Connections received on a CPU that no core runs on are spread by
    /// the hash. Leave this off while another process serves the same port,
    /// as in a rolling restart. It does nothing for HTTP/3, on systems
    /// other than Linux, or with more workers than CPUs.
    pub fn steer_by_cpu(mut self, steer: bool) -> Server {
        self.steer = steer;
        self
    }

    /// Before a streamed request starts on a core that has others in
    /// progress, hand its connection to a core with fewer of them, if there
    /// is one. Off by default.
    ///
    /// Use it when requests take long, as large uploads and downloads do:
    /// clients keep connections open, and without this the ones they use may
    /// all be on the same core. See [`Balance`] for what moves and when.
    pub fn balance(mut self, balance: bool) -> Server {
        self.balance = balance;
        self
    }

    /// Refuse connections past `limit`. Without one there is no limit but
    /// the number of files the process may have open, and a client that
    /// uses that up keeps everybody else out.
    pub fn limit_connections(mut self, limit: &ConnectionLimit) -> Server {
        self.limit = Some(limit.clone());
        self
    }

    /// Stop the server when `shutdown` is triggered.
    pub fn with_shutdown(mut self, shutdown: Shutdown) -> Server {
        self.shutdown = Some(shutdown);
        self
    }

    /// Run until shut down. `make_service` is called once on every core, on
    /// that core's thread, so the service it returns need not be `Send`.
    ///
    /// # Errors
    /// If a runtime cannot start or a listener cannot bind, the kernel
    /// refuses the program behind [`Server::steer_by_cpu`], or HTTP/3 was
    /// asked for without a certificate.
    pub fn serve<F, S>(self, make_service: F) -> io::Result<()>
    where
        F: Fn(usize) -> S + Sync,
        S: Service + 'static,
    {
        let Server {
            addr,
            workers,
            config,
            shutdown,
            tls,
            steer,
            balance,
            limit,
            #[cfg(feature = "http3")]
            http3,
        } = self;
        #[cfg(feature = "http3")]
        if http3 && tls.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTP/3 needs the certificate given to with_tls",
            ));
        }
        let builder = kinetio::Builder::new()
            .workers(workers)
            .spin(config.idle_spin);
        let listeners = Listeners::new(addr, &builder, steer)?;
        let balance = balance.then(|| Balance::new(workers));
        let (make_service, shutdown, tls) = (&make_service, &shutdown, &tls);
        let (balance, limit) = (&balance, &limit);
        let listeners = &listeners;
        let results = builder.run(move |core| async move {
            let listener = listeners.open(core)?;
            let service = Rc::new(make_service(core));
            #[cfg(feature = "http3")]
            let sockets = match tls {
                Some(tls) if http3 && core == 0 => vec![(UdpSocket::bind(addr)?, tls.clone())],
                _ => Vec::new(),
            };
            let listener = Listener::Tcp(listener, tls.clone());
            CoreServer {
                service,
                config,
                shutdown: shutdown.clone(),
                balance: balance.clone().map(|balance| (balance, core)),
                limit: limit.clone(),
                listeners: vec![listener],
                #[cfg(feature = "http3")]
                sockets,
            }
            .serve()
            .await
        })?;
        results.into_iter().collect()
    }
}

/// Where the cores of a [`Server`] get their listeners.
enum Listeners {
    /// Each core binds its own; the kernel's hash picks one, or, on macOS,
    /// kinetio does.
    Hashed(SocketAddr),
    /// Bound together, before the cores start.
    #[cfg(target_os = "linux")]
    Steered(kinetio::net::TcpGroup),
}

impl Listeners {
    fn new(addr: SocketAddr, builder: &kinetio::Builder, steer: bool) -> io::Result<Listeners> {
        #[cfg(target_os = "linux")]
        if steer {
            let cpus = builder.core_cpus();
            // Of two cores on one CPU, only the first would be given any
            // connections.
            let mut distinct = cpus.clone();
            distinct.sort_unstable();
            distinct.dedup();
            if !cpus.is_empty() && distinct.len() == cpus.len() {
                return kinetio::net::TcpGroup::bind(addr, &cpus).map(Listeners::Steered);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (builder, steer);
        Ok(Listeners::Hashed(addr))
    }

    fn open(&self, core: usize) -> io::Result<TcpListener> {
        #[cfg(not(target_os = "linux"))]
        let _ = core;
        match self {
            Listeners::Hashed(addr) => TcpListener::bind_reuseport(*addr),
            #[cfg(target_os = "linux")]
            Listeners::Steered(group) => group.take(core),
        }
    }
}

/// Serve connections from `listener` on the current core until `shutdown`
/// is triggered (forever if `None`).
///
/// This is the single-core building block behind [`Server::serve`]; use it
/// to run kinetio-http inside a kinetio runtime you manage yourself.
///
/// # Errors
/// Currently never; accept failures are retried after a short pause.
pub async fn serve_on<S>(
    listener: TcpListener,
    service: S,
    config: Config,
    shutdown: Option<Shutdown>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    serve_one(Listener::Tcp(listener, None), service, config, shutdown).await;
    Ok(())
}

/// As [`serve_on`], for connections to a Unix socket. Requests that come
/// this way have no [`peer`](kinetio_http_core::Request::peer).
///
/// Cores that share one socket each take a clone of its listener, made
/// with [`std::os::unix::net::UnixListener::try_clone`]; whichever is free
/// first accepts a connection. Who may connect is up to the permissions
/// of the socket's file. Removing that file is up to the caller.
///
/// # Errors
/// Currently never; accept failures are retried after a short pause.
#[cfg(unix)]
pub async fn serve_unix_on<S>(
    listener: UnixListener,
    service: S,
    config: Config,
    shutdown: Option<Shutdown>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    serve_one(Listener::Unix(listener), service, config, shutdown).await;
    Ok(())
}

/// As [`serve_on`], serving TLS 1.3 with `tls`.
///
/// # Errors
/// Currently never; accept failures are retried after a short pause.
#[cfg(feature = "tls")]
pub async fn serve_tls_on<S>(
    listener: TcpListener,
    service: S,
    config: Config,
    tls: Arc<TlsConfig>,
    shutdown: Option<Shutdown>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    let listener = Listener::Tcp(listener, Some(tls));
    serve_one(listener, service, config, shutdown).await;
    Ok(())
}

/// What an accept loop listens on.
enum Listener {
    Tcp(TcpListener, Option<Arc<TlsConfig>>),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    /// The next connection. `None` if it had to be refused.
    async fn accept(&self, limit: Option<&ConnectionLimit>) -> io::Result<Option<Accepted>> {
        let mut place = None;
        let mut admitted = |peer| {
            place = limit.and_then(|limit| limit.admit(peer, Over::Tcp));
            limit.is_none() || place.is_some()
        };
        let (io, peer) = match self {
            Listener::Tcp(listener, tls) => {
                let (stream, peer) = listener.accept().await?;
                if !admitted(Some(peer)) {
                    return Ok(None);
                }
                // Responses are written in one piece, so Nagle only adds delay.
                let _ = stream.set_nodelay(true);
                let io = match tls {
                    None => Some(Io::Plain(stream)),
                    #[cfg(not(feature = "tls"))]
                    Some(tls) => match **tls {},
                    // Without random numbers there can be no handshake.
                    #[cfg(feature = "tls")]
                    Some(tls) => Io::tls(stream, tls).ok(),
                };
                (io, Some(peer))
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                let stream = listener.accept().await?;
                (admitted(None).then_some(Io::Unix(stream)), None)
            }
        };
        Ok(io.map(|io| Accepted { io, peer, place }))
    }
}

/// A connection to serve.
struct Accepted {
    io: Io,
    peer: Option<SocketAddr>,
    /// Counts it, if there is a limit.
    place: Option<Place>,
}

/// What one core serves with, for all of its listeners.
struct Serving<S> {
    service: Rc<S>,
    config: Config,
    shutdown: Option<Shutdown>,
    limit: Option<ConnectionLimit>,
    state: Rc<CoreState>,
}

impl<S: Service + 'static> Serving<S> {
    fn new(service: Rc<S>, config: Config, shutdown: Option<Shutdown>) -> Serving<S> {
        Serving {
            service,
            config,
            shutdown,
            limit: None,
            state: Rc::default(),
        }
    }

    /// Serve the connections that `listener` accepts until shutdown.
    async fn accept(&self, listener: Listener) {
        // The tick only exists to notice a shutdown request; a server without
        // a shutdown handle arms no timer and sleeps in the kernel while idle.
        let mut tick = pin!(kinetio::time::sleep(SHUTDOWN_POLL));
        let accept = || listener.accept(self.limit.as_ref());
        while let Some(accepted) = self.unless_shutdown(accept(), tick.as_mut()).await {
            match accepted {
                Ok(None) => {}
                Ok(Some(accepted)) => self.spawn(accepted, None),
                Err(_) => kinetio::time::sleep(ACCEPT_BACKOFF).await,
            }
        }
    }

    /// Serve the connections that other cores hand to this one until shutdown.
    async fn receive(&self, inbox: &mut mpsc::Receiver<Moved>) {
        let mut tick = pin!(kinetio::time::sleep(SHUTDOWN_POLL));
        while let Some(Some(moved)) = self.unless_shutdown(inbox.recv(), tick.as_mut()).await {
            self.go_on(moved);
        }
    }

    /// Go on with a connection from another core.
    fn go_on(&self, moved: Moved) {
        let Moved {
            io,
            peer,
            place,
            unread,
            out,
        } = moved;
        let load = Load::counted(&self.state);
        let arrival = conn::Arrival { unread, out, load };
        let io = io.into();
        self.spawn(Accepted { io, peer, place }, Some(arrival));
    }

    fn spawn(&self, accepted: Accepted, arrival: Option<conn::Arrival>) {
        let (service, state, config) = (self.service.clone(), self.state.clone(), self.config);
        // Counted from here on: the task may first run after the shutdown.
        let fresh = arrival.is_none().then(|| conn::Fresh::new(&state));
        drop(kinetio::spawn(async move {
            // Dropped after the connection.
            let Accepted { place, io, peer } = accepted;
            match conn::serve(&io, peer, service, config, state.clone(), arrival, fresh).await {
                Some(to) => to.go(&state, io, peer, place),
                None => io.close().await,
            }
        }));
    }

    /// The output of `future`, or `None` once the server has to stop.
    async fn unless_shutdown<F: Future>(
        &self,
        future: F,
        mut tick: Pin<&mut Sleep>,
    ) -> Option<F::Output> {
        let mut future = pin!(future);
        poll_fn(|cx| {
            if let Poll::Ready(output) = future.as_mut().poll(cx) {
                return Poll::Ready(Some(output));
            }
            let Some(shutdown) = &self.shutdown else {
                return Poll::Pending;
            };
            loop {
                if shutdown.is_shutdown() {
                    return Poll::Ready(None);
                }
                if tick.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                tick.as_mut().reset(Instant::now() + SHUTDOWN_POLL);
            }
        })
        .await
    }

    /// Have connections close after the response they are working on, and
    /// wait for those.
    async fn drain(&self, mut inbox: Option<mpsc::Receiver<Moved>>) {
        let state = &self.state;
        state.draining.set(true);
        if let Some(seat) = &state.seat {
            seat.close();
        }
        let now = Instant::now();
        let deadline = now + self.config.shutdown_grace;
        let first = now + self.config.shutdown_grace.min(FIRST_REQUEST_GRACE);
        loop {
            // Those that were on their way have a request to answer.
            while let Some(Ok(Some(moved))) = inbox.as_mut().map(mpsc::Receiver::try_recv) {
                self.go_on(moved);
            }
            let idle = state.busy.get() == 0 && state.seat.as_ref().is_none_or(Seat::is_idle);
            let now = Instant::now();
            let all_came = state.fresh.get() == 0 || now >= first;
            if (idle && all_came) || now >= deadline {
                return;
            }
            kinetio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Serve one listener on the current core.
async fn serve_one<S: Service + 'static>(
    listener: Listener,
    service: S,
    config: Config,
    shutdown: Option<Shutdown>,
) {
    let serving = Serving::new(Rc::new(service), config, shutdown);
    serving.accept(listener).await;
    serving.drain(None).await;
}

/// Serves on the current core, on any number of listeners.
///
/// Like [`serve_on`], this is for a kinetio runtime you manage yourself, and
/// it can do what [`Server`] does there: share long requests out over the
/// cores.
///
/// ```no_run
/// # use kinetio_http_io::{Balance, Config, CoreServer};
/// # use kinetio_http_service::Service;
/// # fn run(service: impl Service + Clone + Send + Sync + 'static) -> std::io::Result<()> {
/// let cores = 4;
/// let balance = Balance::new(cores);
/// let (balance, service) = (&balance, &service);
/// let results = kinetio::Builder::new().workers(cores).run(|core| async move {
///     let listener = kinetio::net::TcpListener::bind_reuseport("0.0.0.0:80")?;
///     CoreServer::new(service.clone(), Config::default())
///         .balance(balance, core)
///         .listen(listener)
///         .serve()
///         .await
/// })?;
/// # results.into_iter().collect()
/// # }
/// ```
#[must_use = "a server does nothing until `serve` is called"]
pub struct CoreServer<S> {
    service: Rc<S>,
    config: Config,
    shutdown: Option<Shutdown>,
    balance: Option<(Balance, usize)>,
    limit: Option<ConnectionLimit>,
    listeners: Vec<Listener>,
    #[cfg(feature = "http3")]
    sockets: Vec<(UdpSocket, Arc<TlsConfig>)>,
}

impl<S: Service + 'static> CoreServer<S> {
    /// A server that listens nowhere yet.
    pub fn new(service: S, config: Config) -> CoreServer<S> {
        CoreServer {
            service: Rc::new(service),
            config,
            shutdown: None,
            balance: None,
            limit: None,
            listeners: Vec::new(),
            #[cfg(feature = "http3")]
            sockets: Vec::new(),
        }
    }

    /// Stop when `shutdown` is triggered.
    pub fn with_shutdown(mut self, shutdown: Shutdown) -> CoreServer<S> {
        self.shutdown = Some(shutdown);
        self
    }

    /// Share long requests with the other cores that have this `balance`.
    /// This one is number `core` of them, counted from zero.
    pub fn balance(mut self, balance: &Balance, core: usize) -> CoreServer<S> {
        self.balance = Some((balance.clone(), core));
        self
    }

    /// Refuse connections past `limit`, which the servers of the other cores
    /// share.
    pub fn limit_connections(mut self, limit: &ConnectionLimit) -> CoreServer<S> {
        self.limit = Some(limit.clone());
        self
    }

    /// Serve connections to `listener`, as [`serve_on`] does.
    pub fn listen(mut self, listener: TcpListener) -> CoreServer<S> {
        self.listeners.push(Listener::Tcp(listener, None));
        self
    }

    /// Serve connections to a Unix socket, as [`serve_unix_on`] does.
    #[cfg(unix)]
    pub fn listen_unix(mut self, listener: UnixListener) -> CoreServer<S> {
        self.listeners.push(Listener::Unix(listener));
        self
    }

    /// Serve connections with TLS, as [`serve_tls_on`] does. They stay on
    /// their core.
    #[cfg(feature = "tls")]
    pub fn listen_tls(mut self, listener: TcpListener, tls: Arc<TlsConfig>) -> CoreServer<S> {
        self.listeners.push(Listener::Tcp(listener, Some(tls)));
        self
    }

    /// Serve HTTP/3 on `socket`, as [`serve_h3_on`](crate::serve_h3_on)
    /// does. Of the cores of a server only one can have the socket of a
    /// port.
    #[cfg(feature = "http3")]
    pub fn listen_h3(mut self, socket: UdpSocket, tls: Arc<TlsConfig>) -> CoreServer<S> {
        self.sockets.push((socket, tls));
        self
    }

    /// Serve until shut down, or forever.
    ///
    /// # Errors
    /// If the [`Balance`] has no such core, or another server is this core
    /// there. Failures to accept are retried after a short pause.
    pub async fn serve(self) -> io::Result<()> {
        let mut serving = Serving::new(self.service, self.config, self.shutdown);
        serving.limit = self.limit;
        let mut inbox = None;
        if let Some((balance, core)) = self.balance {
            let Some((seat, receiver)) = balance.sit(core) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the balance has no such core, or it is taken",
                ));
            };
            serving.state = Rc::new(CoreState {
                seat: Some(seat),
                ..CoreState::default()
            });
            inbox = Some(receiver);
        }
        #[cfg(feature = "http3")]
        let quic: Vec<_> = self
            .sockets
            .into_iter()
            .map(|(socket, tls)| {
                kinetio::spawn(crate::h3::serve_shared(
                    socket,
                    serving.service.clone(),
                    serving.config,
                    tls,
                    serving.shutdown.clone(),
                    serving.limit.clone(),
                ))
            })
            .collect();
        {
            let serving = &serving;
            let mut loops: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
            for listener in self.listeners {
                loops.push(Box::pin(serving.accept(listener)));
            }
            if let Some(inbox) = &mut inbox {
                loops.push(Box::pin(serving.receive(inbox)));
            }
            // They all end at shutdown.
            poll_fn(|cx| {
                loops.retain_mut(|each| each.as_mut().poll(cx).is_pending());
                if loops.is_empty() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        }
        serving.drain(inbox).await;
        #[cfg(feature = "http3")]
        for each in quic {
            each.await
                .unwrap_or_else(|_| Err(io::Error::other("the HTTP/3 task failed")))?;
        }
        Ok(())
    }
}
