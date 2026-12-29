//! Cores that share a `Balance` hand connections to each other.
#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kinetio::DriverKind;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{
    Balance, Config, CoreServer, HeaderList, Request, Response, Server, Service, Shutdown,
    StatusCode,
};

const CORES: usize = 3;

/// Streamed requests that wait for `open`, and what they have seen.
#[derive(Default)]
struct Gate {
    open: AtomicBool,
    waiting: AtomicUsize,
}

/// Answers with the number of the core, and streamed requests also with
/// their body.
struct App {
    core: usize,
    gate: Arc<Gate>,
}

impl Service for App {
    async fn call(&self, _: Request<'_>) -> Response {
        Response::text(format!("{}:", self.core))
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.path() != "/plain"
    }

    async fn call_stream(
        &self,
        req: Request<'_>,
        mut body: BodyReader,
        mut response: ResponseWriter,
    ) {
        let mut all = format!("{}:", self.core).into_bytes();
        while body.read(&mut all).await.unwrap() > 0 {}
        if req.path() == "/hold" {
            self.gate.waiting.fetch_add(1, Ordering::SeqCst);
            while !self.gate.open.load(Ordering::SeqCst) {
                kinetio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        response.send_sized_head(StatusCode::OK, HeaderList::new(), all.len() as u64);
        response.write(&all).await.unwrap();
        response.finish(None);
    }
}

/// Of whose cores only the first accepts connections.
struct Lopsided {
    gate: Arc<Gate>,
    shutdown: Shutdown,
    threads: Vec<JoinHandle<()>>,
    connect: Box<dyn Fn() -> Conn>,
}

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

struct Conn(Box<dyn Stream>);

impl Conn {
    fn send(&mut self, method: &str, path: &str, body: &[u8]) {
        let mut all = format!(
            "{method} {path} HTTP/1.1\r\nhost: t\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        all.extend_from_slice(body);
        self.0.write_all(&all).unwrap();
    }

    /// The core that answered, and the rest of the response's body.
    fn receive(&mut self) -> (usize, Vec<u8>) {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            assert_eq!(self.0.read(&mut byte).unwrap(), 1, "closed");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        let length = head.split("content-length: ").nth(1).unwrap();
        let length = length.split("\r\n").next().unwrap().parse().unwrap();
        let mut body = vec![0; length];
        self.0.read_exact(&mut body).unwrap();
        let rest = body.split_off(2);
        (usize::from(body[0] - b'0'), rest)
    }

    fn get(&mut self, path: &str) -> usize {
        self.send("GET", path, b"");
        self.receive().0
    }
}

impl Lopsided {
    fn start(driver: DriverKind, unix: bool) -> Lopsided {
        let gate = Arc::new(Gate::default());
        let shutdown = Shutdown::new();
        let balance = Balance::new(CORES);
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("kinetio-http-b{}-{n}.sock", std::process::id()));
        let (mut tcp, mut local) = (None, None);
        let connect: Box<dyn Fn() -> Conn> = if unix {
            local = Some(UnixListener::bind(&path).unwrap());
            let accepting = local.as_ref().unwrap().try_clone().unwrap();
            // Open for as long as the test connects.
            Box::new(move || {
                let _ = &accepting;
                Conn(Box::new(UnixStream::connect(&path).unwrap()))
            })
        } else {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            tcp = Some(listener);
            Box::new(move || {
                let stream = std::net::TcpStream::connect(addr).unwrap();
                stream.set_nodelay(true).unwrap();
                Conn(Box::new(stream))
            })
        };
        let ready = Arc::new(std::sync::Barrier::new(CORES + 1));
        let threads = (0..CORES)
            .map(|core| {
                let (gate, shutdown, balance) = (gate.clone(), shutdown.clone(), balance.clone());
                let (tcp, local, ready) = (tcp.take(), local.take(), ready.clone());
                std::thread::spawn(move || {
                    let runtime = kinetio::Builder::new().driver(driver).build().unwrap();
                    runtime.block_on(async {
                        let mut server = CoreServer::new(App { core, gate }, Config::default())
                            .with_shutdown(shutdown)
                            .balance(&balance, core);
                        if let Some(tcp) = tcp {
                            server = server.listen(tcp.into());
                        }
                        if let Some(local) = local {
                            server = server.listen_unix(local.into());
                        }
                        // Once it has begun to serve.
                        kinetio::spawn(async move { ready.wait() });
                        server.serve().await.unwrap();
                    });
                })
            })
            .collect();
        ready.wait();
        Lopsided {
            gate,
            shutdown,
            threads,
            connect,
        }
    }

    fn until_waiting(&self, count: usize) {
        let start = Instant::now();
        while self.gate.waiting.load(Ordering::SeqCst) < count {
            assert!(start.elapsed() < Duration::from_secs(20), "stuck");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn stop(mut self) {
        self.shutdown.shutdown();
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
    }
}

/// Run with every driver and kind of socket.
fn everywhere(test: impl Fn(Lopsided)) {
    let drivers = [
        DriverKind::Auto,
        #[cfg(target_os = "linux")]
        DriverKind::Epoll,
    ];
    for driver in drivers {
        for unix in [false, true] {
            test(Lopsided::start(driver, unix));
        }
    }
}

#[test]
fn long_requests_spread_out() {
    everywhere(|server| {
        let mut conns: Vec<Conn> = (0..4 * CORES).map(|_| (server.connect)()).collect();
        // They all start on the core that listens, and stay for short and
        // for whole requests.
        for conn in &mut conns {
            assert_eq!(conn.get("/plain"), 0);
            assert_eq!(conn.get("/stream"), 0);
        }
        for round in 0..3 {
            for (i, conn) in conns.iter_mut().enumerate() {
                conn.send("POST", "/hold", &[i as u8]);
                server.until_waiting(round * 4 * CORES + i + 1);
            }
            server.gate.open.store(true, Ordering::SeqCst);
            let mut count = [0; CORES];
            for (i, conn) in conns.iter_mut().enumerate() {
                let (core, body) = conn.receive();
                assert_eq!(body, [i as u8]);
                count[core] += 1;
            }
            assert_eq!(count, [4; CORES]);
            server.gate.open.store(false, Ordering::SeqCst);
        }
        drop(conns);
        server.stop();
    });
}

/// Whatever has arrived on the connection comes along.
#[test]
fn a_move_loses_nothing() {
    everywhere(|server| {
        let mut busy = (server.connect)();
        busy.send("GET", "/hold", b"");
        server.until_waiting(1);
        let large: Vec<u8> = (0..300_000u32).flat_map(u32::to_le_bytes).collect();
        for body in [&b"small"[..], &large] {
            let mut conn = (server.connect)();
            // In one piece: a request before the one that has it moved, and
            // two after.
            let mut all = b"GET /plain HTTP/1.1\r\nhost: t\r\n\r\n".to_vec();
            for path in ["/stream", "/stream", "/plain"] {
                all.extend_from_slice(
                    format!(
                        "POST {path} HTTP/1.1\r\nhost: t\r\ncontent-length: {}\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                );
                all.extend_from_slice(body);
                // Answers are sent while the request is.
                if body.len() > 1000 {
                    break;
                }
            }
            conn.0.write_all(&all).unwrap();
            assert_eq!(conn.receive().0, 0);
            let (core, echo) = conn.receive();
            assert_ne!(core, 0);
            assert!(echo == body);
            if body.len() < 1000 {
                // Not moved again so soon, and there is no reason to.
                assert_eq!(conn.receive(), (core, body.to_vec()));
                assert_eq!(conn.receive().0, core);
            }
            assert_eq!(conn.get("/stream"), core);
        }
        server.gate.open.store(true, Ordering::SeqCst);
        assert_eq!(busy.receive().0, 0);
        drop(busy);
        server.stop();
    });
}

/// Requests in progress get their answer after a shutdown, also on
/// connections that have moved.
#[test]
fn shutdown_forgets_nobody() {
    for _ in 0..5 {
        everywhere(|server| {
            let mut conns: Vec<Conn> = (0..8 * CORES).map(|_| (server.connect)()).collect();
            for conn in &mut conns {
                assert_eq!(conn.get("/plain"), 0);
            }
            for conn in &mut conns {
                conn.send("GET", "/hold", b"");
            }
            server.until_waiting(conns.len());
            server.shutdown.shutdown();
            server.gate.open.store(true, Ordering::SeqCst);
            for conn in &mut conns {
                conn.receive();
            }
            server.stop();
        });
    }
}

/// Moves from every core to every other, with short requests in between.
#[test]
fn many_moves() {
    let addr = {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        free.local_addr().unwrap()
    };
    let shutdown = Shutdown::new();
    let server = Server::bind(addr)
        .unwrap()
        .workers(CORES)
        .balance(true)
        .with_shutdown(shutdown.clone());
    let gate = Arc::new(Gate::default());
    gate.open.store(true, Ordering::SeqCst);
    let serving = std::thread::spawn(move || {
        server.serve(|core| App {
            core,
            gate: gate.clone(),
        })
    });
    while std::net::TcpStream::connect(addr).is_err() {
        std::thread::sleep(Duration::from_millis(5));
    }
    let clients: Vec<_> = (0..16u32)
        .map(|client| {
            std::thread::spawn(move || {
                let mut conn = Conn(Box::new(std::net::TcpStream::connect(addr).unwrap()));
                let start = Instant::now();
                let (mut moves, mut last) = (0, conn.get("/plain"));
                let mut n = client;
                while start.elapsed() < Duration::from_secs(2) {
                    n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let body = vec![n as u8; (n >> 12) as usize % 200_000];
                    conn.send("POST", "/stream", &body);
                    let (core, echo) = conn.receive();
                    assert!(echo == body);
                    moves += usize::from(core != last);
                    last = core;
                }
                moves
            })
        })
        .collect();
    let moves: usize = clients.into_iter().map(|c| c.join().unwrap()).sum();
    assert!(moves > 0);
    shutdown.shutdown();
    serving.join().unwrap().unwrap();
}

#[test]
fn a_seat_is_for_one() {
    let balance = Balance::new(1);
    let gate = Arc::new(Gate::default());
    let shutdown = Shutdown::new();
    shutdown.shutdown();
    let serve = |core| {
        let app = App {
            core,
            gate: gate.clone(),
        };
        let server = CoreServer::new(app, Config::default())
            .with_shutdown(shutdown.clone())
            .balance(&balance, core);
        kinetio::block_on(server.serve())
    };
    serve(1).unwrap_err();
    serve(0).unwrap();
    serve(0).unwrap_err();
}
