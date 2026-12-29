//! A server with a `ConnectionLimit` has no more connections than it says.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Barrier};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use common::Client;
use kinetio_http::{
    Balance, Config, ConnectionLimit, CoreServer, Request, Response, Server, Service, Shutdown,
};

const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: t\r\n\r\n";

struct App;

impl Service for App {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::text("ok")
    }
}

struct Running {
    addr: SocketAddr,
    shutdown: Shutdown,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// One core, serving as `with` says.
    fn start(with: impl FnOnce(CoreServer<App>) -> CoreServer<App> + Send + 'static) -> Running {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = Shutdown::new();
        let stop = shutdown.clone();
        let thread = std::thread::spawn(move || {
            kinetio::Runtime::new().unwrap().block_on(async move {
                let server = CoreServer::new(App, Config::default()).with_shutdown(stop);
                let server = server.listen(listener.into());
                with(server).serve().await.unwrap();
            });
        });
        Running {
            addr,
            shutdown,
            threads: vec![thread],
        }
    }

    fn stop(self) {
        self.shutdown.shutdown();
        for thread in self.threads {
            thread.join().unwrap();
        }
    }
}

/// Wait until `limit` counts `open` connections.
fn until(limit: &ConnectionLimit, open: usize) {
    let start = Instant::now();
    while limit.open() != open {
        assert!(start.elapsed() < Duration::from_secs(20), "{limit:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether the server answers on a new connection, which stays open.
fn served(addr: SocketAddr) -> Option<Client> {
    let mut conn = Client::connect(addr);
    // Fails if it is closed already.
    let _ = conn.stream.write_all(GET);
    let mut first = [0];
    let answered = conn.stream.read(&mut first).is_ok_and(|n| n == 1);
    answered.then_some(conn)
}

/// Connections that never send anything count too.
#[test]
fn one_more_is_closed_and_one_less_makes_room() {
    let limit = ConnectionLimit::new(3);
    let given = limit.clone();
    let server = Running::start(move |server| server.limit_connections(&given));
    let mut idle: Vec<_> = (0..2).map(|_| Client::connect(server.addr)).collect();
    until(&limit, 2);
    let third = served(server.addr).expect("there is room for a third");
    assert_eq!(limit.open(), 3);
    for refused in 1..=3 {
        assert!(served(server.addr).is_none());
        assert_eq!((limit.open(), limit.refused()), (3, refused));
    }
    // Those that are open go on.
    idle[0].send(GET);
    assert_eq!(idle[0].read_reply(false).status, 200);
    drop(third);
    until(&limit, 2);
    let _third = served(server.addr).expect("there is room again");
    assert_eq!(limit.refused(), 3);
    server.stop();
    assert_eq!(limit.open(), 0);
}

/// Those that come over a Unix socket have no address, and those of this
/// host only count in all if told so.
#[cfg(unix)]
#[test]
fn each_address_has_a_limit_of_its_own() {
    use std::os::unix::net::{UnixListener, UnixStream};

    for (except, name) in [(false, "a"), (true, "b")] {
        let mut limit = ConnectionLimit::new(6).per_address(2);
        if except {
            limit = limit.except_loopback();
        }
        let path = std::env::temp_dir();
        let path = path.join(format!("kinetio-http-l{}{name}.sock", std::process::id()));
        let local = UnixListener::bind(&path).unwrap();
        let given = limit.clone();
        let server = Running::start(move |server| {
            let server = server.listen_unix(local.into());
            server.limit_connections(&given)
        });
        let open: Vec<_> = (0..4).filter_map(|_| served(server.addr)).collect();
        assert_eq!(open.len(), if except { 4 } else { 2 });
        let local: Vec<_> = (0..5)
            .map(|_| UnixStream::connect(&path).unwrap())
            .filter_map(|mut conn| {
                let _ = conn.write_all(GET);
                let answered = conn.read(&mut [0]).is_ok_and(|n| n == 1);
                answered.then_some(conn)
            })
            .collect();
        assert_eq!(open.len() + local.len(), 6);
        assert_eq!(limit.open(), 6);
        server.stop();
        assert_eq!(limit.open(), 0);
        std::fs::remove_file(path).unwrap();
    }
}

/// The servers of all cores count together.
#[test]
fn a_server_has_one_limit_for_all_its_cores() {
    let limit = ConnectionLimit::new(5);
    let addr = {
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap()
    };
    let shutdown = Shutdown::new();
    let server = Server::bind(addr)
        .unwrap()
        .workers(3)
        .limit_connections(&limit)
        .with_shutdown(shutdown.clone());
    let serving = std::thread::spawn(move || server.serve(|_| App));
    let start = Instant::now();
    let mut open = Vec::new();
    while open.len() < 5 {
        assert!(start.elapsed() < Duration::from_secs(20), "stuck");
        if std::net::TcpStream::connect(addr).is_ok() {
            open.extend(served(addr));
        }
    }
    until(&limit, 5);
    for _ in 0..20 {
        assert!(served(addr).is_none());
    }
    assert!(limit.refused() >= 20);
    shutdown.shutdown();
    serving.join().unwrap().unwrap();
    assert_eq!(limit.open(), 0);
}

/// A handshake costs far more than a connection, so it must not begin.
#[cfg(feature = "tls")]
#[test]
fn tls_is_refused_before_its_handshake() {
    let read = |name| std::fs::read_to_string(common::fixture(name)).unwrap();
    let tls = kinetio_http::tls::ServerConfig::from_pem(&read("cert.pem"), &read("pkcs8.pem"));
    let tls = Arc::new(tls.unwrap());
    let limit = ConnectionLimit::new(1);
    let given = limit.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Running::start(move |server| {
        let server = server.listen_tls(listener.into(), tls);
        server.limit_connections(&given)
    });
    // No message begins a handshake like this. It gets an alert once the
    // server looks at it.
    let hello = [22, 3, 1, 0, 4, 99, 0, 0, 0];
    let answer = || {
        let mut conn = Client::connect(addr);
        let _ = conn.stream.write_all(&hello);
        let mut all = Vec::new();
        let _ = conn.stream.read_to_end(&mut all);
        all
    };
    assert!(!answer().is_empty(), "it is a TLS server");
    until(&limit, 0);
    let _idle = Client::connect(addr);
    until(&limit, 1);
    assert_eq!(answer(), b"");
    assert_eq!(limit.refused(), 1);
    server.stop();
}

/// A connection keeps its place when another core takes it over.
#[test]
fn a_connection_that_moves_still_counts() {
    use kinetio_http::stream::{BodyReader, ResponseWriter};
    use kinetio_http::{HeaderList, StatusCode};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Streams answers of one byte: its number. They wait for `open`.
    struct Slow(u8, Arc<(AtomicBool, AtomicUsize)>);

    impl Service for Slow {
        async fn call(&self, _: Request<'_>) -> Response {
            Response::text("ok")
        }

        fn is_stream(&self, _: &Request<'_>) -> bool {
            true
        }

        async fn call_stream(&self, _: Request<'_>, _: BodyReader, mut response: ResponseWriter) {
            self.1 .1.fetch_add(1, Ordering::SeqCst);
            while !self.1 .0.load(Ordering::SeqCst) {
                kinetio::time::sleep(Duration::from_millis(1)).await;
            }
            response.send_sized_head(StatusCode::OK, HeaderList::new(), 1);
            response.write(&[self.0]).await.unwrap();
            response.finish(None);
        }
    }

    let limit = ConnectionLimit::new(4);
    let gate = Arc::new((AtomicBool::new(false), AtomicUsize::new(0)));
    let (balance, shutdown) = (Balance::new(2), Shutdown::new());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut listener = Some(listener);
    let ready = Arc::new(Barrier::new(3));
    let threads: Vec<_> = (0..2_u8)
        .map(|core| {
            // Only the first core accepts.
            let (listener, gate) = (listener.take(), gate.clone());
            let (limit, balance) = (limit.clone(), balance.clone());
            let (shutdown, ready) = (shutdown.clone(), ready.clone());
            std::thread::spawn(move || {
                kinetio::Runtime::new().unwrap().block_on(async move {
                    let mut server = CoreServer::new(Slow(core, gate), Config::default())
                        .with_shutdown(shutdown)
                        .limit_connections(&limit)
                        .balance(&balance, usize::from(core));
                    if let Some(listener) = listener {
                        server = server.listen(listener.into());
                    }
                    kinetio::spawn(async move { ready.wait() });
                    server.serve().await.unwrap();
                });
            })
        })
        .collect();
    ready.wait();
    let mut conns: Vec<_> = (1..=4)
        .map(|n| {
            let mut conn = Client::connect(addr);
            conn.send(GET);
            let start = Instant::now();
            while gate.1.load(Ordering::SeqCst) < n {
                assert!(start.elapsed() < Duration::from_secs(20), "stuck");
                std::thread::sleep(Duration::from_millis(1));
            }
            conn
        })
        .collect();
    assert_eq!(limit.open(), 4);
    assert!(Client::connect(addr).is_closed());
    gate.0.store(true, Ordering::SeqCst);
    let mut moved = 0;
    for conn in &mut conns {
        moved += conn.read_reply(false).body[0];
    }
    assert!(moved > 0, "some are on the other core");
    drop(conns);
    until(&limit, 0);
    shutdown.shutdown();
    for thread in threads {
        thread.join().unwrap();
    }
}
