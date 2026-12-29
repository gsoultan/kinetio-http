use std::cell::Cell;
use std::future::{poll_fn, Future};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::pin;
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
use kinetio_http_service::Service;
#[cfg(feature = "tls")]
use kinetio_http_tls::ServerConfig as TlsConfig;

use crate::conn;
use crate::io::Io;

/// Without TLS no value of this exists, and every connection is plain.
#[cfg(not(feature = "tls"))]
#[derive(Debug)]
enum TlsConfig {}

/// How often an accept loop checks its [`Shutdown`] handle.
const SHUTDOWN_POLL: Duration = Duration::from_millis(100);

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
    /// How long a client may take to send one whole request, from its first
    /// byte. A client that makes no progress reading a response for this
    /// long is disconnected too; one that takes less than about 64 KiB in
    /// that time may be. Default 30 s.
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
    /// Set once shutdown starts; connections then close after their
    /// current response.
    pub(crate) draining: Cell<bool>,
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
        let (make_service, shutdown, tls) = (&make_service, &shutdown, &tls);
        let listeners = &listeners;
        let results = builder.run(move |core| async move {
            let listener = listeners.open(core)?;
            let service = Rc::new(make_service(core));
            #[cfg(feature = "http3")]
            let quic = match tls {
                Some(tls) if http3 && core == 0 => {
                    let socket = UdpSocket::bind(addr)?;
                    Some(kinetio::spawn(crate::h3::serve_shared(
                        socket,
                        service.clone(),
                        config,
                        tls.clone(),
                        shutdown.clone(),
                    )))
                }
                _ => None,
            };
            let listener = Listener::Tcp(listener, tls.clone());
            accept_loop(listener, service, config, shutdown.clone()).await?;
            #[cfg(feature = "http3")]
            match quic {
                Some(quic) => quic
                    .await
                    .unwrap_or_else(|_| Err(io::Error::other("the HTTP/3 task failed"))),
                None => Ok(()),
            }
            #[cfg(not(feature = "http3"))]
            Ok(())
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
    let listener = Listener::Tcp(listener, None);
    accept_loop(listener, Rc::new(service), config, shutdown).await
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
    let listener = Listener::Unix(listener);
    accept_loop(listener, Rc::new(service), config, shutdown).await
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
    accept_loop(listener, Rc::new(service), config, shutdown).await
}

/// What an accept loop listens on.
enum Listener {
    Tcp(TcpListener, Option<Arc<TlsConfig>>),
    #[cfg(unix)]
    Unix(UnixListener),
}

impl Listener {
    /// The next connection, and where it comes from. `None` in place of
    /// the connection if it has to be refused.
    async fn accept(&self) -> io::Result<(Option<Io>, Option<SocketAddr>)> {
        match self {
            Listener::Tcp(listener, tls) => {
                let (stream, peer) = listener.accept().await?;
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
                Ok((io, Some(peer)))
            }
            #[cfg(unix)]
            Listener::Unix(listener) => Ok((Some(Io::Unix(listener.accept().await?)), None)),
        }
    }
}

async fn accept_loop<S>(
    listener: Listener,
    service: Rc<S>,
    config: Config,
    shutdown: Option<Shutdown>,
) -> io::Result<()>
where
    S: Service + 'static,
{
    let state = Rc::new(CoreState::default());

    // The tick only exists to notice a shutdown request; a server without a
    // shutdown handle arms no timer and sleeps in the kernel while idle.
    let mut tick = pin!(kinetio::time::sleep(SHUTDOWN_POLL));
    loop {
        let accepted = {
            let mut accept = pin!(listener.accept());
            poll_fn(|cx| {
                if let Poll::Ready(result) = accept.as_mut().poll(cx) {
                    return Poll::Ready(Some(result));
                }
                let Some(shutdown) = &shutdown else {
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
        };
        match accepted {
            None => break,
            Some(Ok((None, _))) => {}
            Some(Ok((Some(io), peer))) => {
                let (service, state) = (service.clone(), state.clone());
                drop(kinetio::spawn(async move {
                    conn::serve(&io, peer, service, config, state).await;
                    io.close().await;
                }));
            }
            Some(Err(_)) => kinetio::time::sleep(ACCEPT_BACKOFF).await,
        }
    }

    // Drain: connections close after the response they are working on.
    state.draining.set(true);
    let deadline = Instant::now() + config.shutdown_grace;
    while state.busy.get() > 0 && Instant::now() < deadline {
        kinetio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}
