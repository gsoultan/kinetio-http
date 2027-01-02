//! A test server on its own thread and a minimal blocking HTTP client.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use kinetio_http::{serve_on, Config, Service, Shutdown};

/// A test-only key or certificate.
pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kinetio-http-tls/tests/fixtures")
        .join(name)
}

/// Build the Go HTTP/3 client, or say why not.
#[cfg(feature = "http3")]
pub fn go_client() -> Option<PathBuf> {
    static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one_at_a_time = BUILD.lock().unwrap();
    if std::process::Command::new("go")
        .arg("version")
        .output()
        .is_err()
    {
        eprintln!("skipped: go is not installed");
        return None;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/h3-go");
    // Test programs run side by side, each with a client of its own.
    let client = concat!("h3-go-", env!("CARGO_CRATE_NAME"));
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join(client);
    let build = std::process::Command::new("go")
        .args(["build", "-o"])
        .arg(&client)
        .arg(".")
        .current_dir(&source)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    Some(client)
}

pub struct TestServer {
    pub addr: SocketAddr,
    pub shutdown: Shutdown,
    thread: Option<JoinHandle<()>>,
}

impl TestServer {
    /// Run `make()` on a single-core kinetio runtime in a new thread.
    pub fn start<S, F>(config: Config, make: F) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
    {
        TestServer::run(config, make, |listener, service, config, shutdown| {
            serve_on(listener, service, config, Some(shutdown))
        })
    }

    /// As [`TestServer::start`], serving TLS with the test certificate
    /// for `localhost`.
    #[cfg(feature = "tls")]
    pub fn start_tls<S, F>(config: Config, make: F) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
    {
        let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
        let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
        let tls = kinetio_http::tls::ServerConfig::from_pem(&certificate, &key)
            .unwrap()
            .alpn(&[b"h2", b"http/1.1"])
            .unwrap();
        TestServer::start_with(config, Arc::new(tls), make)
    }

    /// Serve HTTP/3 over UDP with the test certificate for `localhost`.
    #[cfg(feature = "http3")]
    pub fn start_h3<S, F>(config: Config, make: F) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
    {
        let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
        let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
        let tls = kinetio_http::tls::ServerConfig::from_pem(&certificate, &key).unwrap();
        TestServer::start_h3_with(config, Arc::new(tls), make)
    }

    /// As [`TestServer::start_h3`], with `tls`.
    #[cfg(feature = "http3")]
    pub fn start_h3_with<S, F>(
        config: Config,
        tls: Arc<kinetio_http::tls::ServerConfig>,
        make: F,
    ) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
    {
        let shutdown = Shutdown::new();
        let handle = shutdown.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let runtime = kinetio::Runtime::new().unwrap();
            runtime.block_on(async move {
                let socket = kinetio::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                tx.send(socket.local_addr().unwrap()).unwrap();
                kinetio_http::serve_h3_on(socket, make(), config, tls, Some(handle))
                    .await
                    .unwrap();
            });
        });
        let addr = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        TestServer {
            addr,
            shutdown,
            thread: Some(thread),
        }
    }

    /// As [`TestServer::start`], over TLS with `tls`.
    #[cfg(feature = "tls")]
    pub fn start_with<S, F>(
        config: Config,
        tls: Arc<kinetio_http::tls::ServerConfig>,
        make: F,
    ) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
    {
        TestServer::run(config, make, |listener, service, config, shutdown| {
            kinetio_http::serve_tls_on(listener, service, config, tls, Some(shutdown))
        })
    }

    /// Run `serve` with `make()` on a new thread's runtime.
    fn run<S, F, G, R>(config: Config, make: F, serve: G) -> TestServer
    where
        S: Service + 'static,
        F: FnOnce() -> S + Send + 'static,
        G: FnOnce(kinetio::net::TcpListener, S, Config, Shutdown) -> R + Send + 'static,
        R: Future<Output = std::io::Result<()>>,
    {
        let shutdown = Shutdown::new();
        let handle = shutdown.clone();
        let (tx, rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let runtime = kinetio::Runtime::new().unwrap();
            runtime.block_on(async move {
                let listener = kinetio::net::TcpListener::bind("127.0.0.1:0").unwrap();
                tx.send(listener.local_addr().unwrap()).unwrap();
                serve(listener, make(), config, handle).await.unwrap();
            });
        });
        let addr = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        TestServer {
            addr,
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn connect(&self) -> Client {
        Client::connect(self.addr)
    }

    /// Trigger shutdown and wait for the server thread to finish.
    pub fn stop(mut self) {
        self.shutdown.shutdown();
        self.thread.take().unwrap().join().unwrap();
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.shutdown();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

pub struct Client {
    pub stream: TcpStream,
    pending: Vec<u8>,
}

impl Client {
    pub fn connect(addr: SocketAddr) -> Client {
        let stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        Client {
            stream,
            pending: Vec::new(),
        }
    }

    pub fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
    }

    fn fill(&mut self) -> usize {
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).unwrap_or(0);
        self.pending.extend_from_slice(&chunk[..n]);
        n
    }

    /// Read one response. `head_only` is for responses to HEAD.
    pub fn read_reply(&mut self, head_only: bool) -> Reply {
        let head_end = loop {
            if let Some(p) = self.pending.windows(4).position(|w| w == b"\r\n\r\n") {
                break p + 4;
            }
            assert!(self.fill() > 0, "connection closed before a response head");
        };
        let head = String::from_utf8(self.pending[..head_end].to_vec()).unwrap();
        let status: u16 = head[9..12].parse().unwrap();
        let mut reply = Reply {
            status,
            head,
            body: Vec::new(),
        };
        let length: usize = reply
            .header("content-length")
            .map_or(0, |v| v.parse().unwrap());
        let body_len = if head_only { 0 } else { length };
        while self.pending.len() < head_end + body_len {
            assert!(self.fill() > 0, "connection closed inside a response body");
        }
        reply.body = self.pending[head_end..head_end + body_len].to_vec();
        self.pending.drain(..head_end + body_len);
        reply
    }

    pub fn request(&mut self, bytes: &[u8]) -> Reply {
        self.send(bytes);
        self.read_reply(false)
    }

    /// Whether the server has closed the connection (no further bytes).
    pub fn is_closed(&mut self) -> bool {
        self.pending.is_empty() && self.fill() == 0
    }
}
