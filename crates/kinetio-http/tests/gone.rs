//! Clients that leave before they have their answer, over HTTP/1.1: their
//! handlers are dropped instead of working on for nobody. The read that
//! shows it also meets whatever a client sends early, and that must not be
//! lost.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::TestServer;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::{Config, HeaderList, Request, Response, Service, StatusCode};

/// How long to wait for anything that should happen at once.
const PATIENCE: Duration = Duration::from_secs(5);

/// Every test runs over TCP and, if it is built in, over TLS.
const SECURE: &[bool] = if cfg!(feature = "tls") {
    &[false, true]
} else {
    &[false]
};

/// What the handlers tell the test, and it them.
#[derive(Default)]
struct Seen {
    started: AtomicUsize,
    /// Handlers dropped before they were done.
    dropped: AtomicUsize,
    done: AtomicUsize,
    /// Handlers at a gate wait for this.
    open: AtomicBool,
}

impl Seen {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    fn dropped(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }

    fn done(&self) -> usize {
        self.done.load(Ordering::SeqCst)
    }
}

/// A handler at work.
struct Work {
    seen: Arc<Seen>,
    done: bool,
}

impl Work {
    fn start(seen: &Arc<Seen>) -> Work {
        seen.started.fetch_add(1, Ordering::SeqCst);
        Work {
            seen: seen.clone(),
            done: false,
        }
    }

    fn done(mut self) {
        self.done = true;
    }

    async fn gate(&self) {
        while !self.seen.open.load(Ordering::SeqCst) {
            kinetio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let count = if self.done {
            &self.seen.done
        } else {
            &self.seen.dropped
        };
        count.fetch_add(1, Ordering::SeqCst);
    }
}

/// Answers with the request's query and the length of its body, after what
/// the last part of the path says. Below `/stream` the body is read as it
/// arrives, unless the path says `unread`.
struct App(Arc<Seen>);

impl App {
    async fn answer(&self, req: &Request<'_>, body: usize) -> String {
        let work = Work::start(&self.0);
        match req.path().rsplit('/').next().unwrap() {
            "never" => std::future::pending().await,
            "gate" => work.gate().await,
            // Not ready for a while, like a handler that asks a database.
            "turn" => {
                for _ in 0..3 {
                    kinetio::yield_now().await;
                }
            }
            _ => {}
        }
        work.done();
        format!("{} {body}", req.query().unwrap_or_default())
    }

    /// Goes on in a protocol that is no longer HTTP, with a gate in the path
    /// only once that is open. When the client has said all it will, it
    /// hears it again.
    async fn switch(&self, req: &Request<'_>, mut body: BodyReader, mut out: ResponseWriter) {
        let work = Work::start(&self.0);
        let mut got = Vec::new();
        // Whatever has come by now is not the request's.
        assert_eq!(body.read(&mut got).await, Ok(0));
        if req.path().contains("/gate/") {
            work.gate().await;
        }
        assert_eq!(body.read(&mut got).await, Ok(0));
        out.send_head(StatusCode::SWITCHING_PROTOCOLS, HeaderList::new());
        while body.read(&mut got).await.unwrap() > 0 {}
        kinetio::time::sleep(Duration::from_millis(5)).await;
        out.write(&got).await.unwrap();
        out.finish(None);
        work.done();
    }
}

impl Service for App {
    async fn call(&self, req: Request<'_>) -> Response {
        Response::text(self.answer(&req, req.body().len()).await)
    }

    fn is_stream(&self, req: &Request<'_>) -> bool {
        req.path().starts_with("/stream/")
    }

    async fn call_stream(&self, req: Request<'_>, mut body: BodyReader, mut out: ResponseWriter) {
        if req.path().ends_with("/switch") {
            return self.switch(&req, body, out).await;
        }
        let mut got = Vec::new();
        if !req.path().contains("/unread/") {
            while body.read(&mut got).await.unwrap() > 0 {}
        }
        let after = req.path().ends_with("/after").then(|| Work::start(&self.0));
        let answer = self.answer(&req, got.len()).await;
        out.send_sized_head(StatusCode::OK, HeaderList::new(), answer.len() as u64);
        out.write(answer.as_bytes()).await.unwrap();
        out.finish(None);
        if let Some(work) = after {
            work.gate().await;
            work.done();
        }
    }
}

fn start(secure: bool) -> (TestServer, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let app = App(seen.clone());
    #[cfg(feature = "tls")]
    if secure {
        let chain = std::fs::read_to_string(common::fixture("chain.pem")).unwrap();
        let key = std::fs::read_to_string(common::fixture("pkcs8.pem")).unwrap();
        let tls = kinetio_http::tls::ServerConfig::from_pem(&chain, &key).unwrap();
        let server = TestServer::start_with(Config::default(), Arc::new(tls), move || app);
        return (server, seen);
    }
    assert!(!secure);
    (TestServer::start(Config::default(), move || app), seen)
}

/// A client over TCP or TLS that does what it is told and no more.
struct Client {
    tcp: TcpStream,
    #[cfg(feature = "tls")]
    tls: Option<kinetio_http_tls::Connection>,
    /// What has arrived and not been looked at yet.
    got: Vec<u8>,
}

impl Client {
    fn connect(server: &TestServer, secure: bool) -> Client {
        let tcp = TcpStream::connect(server.addr).unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut client = Client {
            tcp,
            #[cfg(feature = "tls")]
            tls: None,
            got: Vec::new(),
        };
        if secure {
            client.shake_hands();
        }
        client
    }

    #[cfg(feature = "tls")]
    fn shake_hands(&mut self) {
        let roots = std::fs::read_to_string(common::fixture("ca.pem")).unwrap();
        let config = kinetio_http_tls::ClientConfig::with_roots_pem(&roots).unwrap();
        self.tls = Some(kinetio_http_tls::Connection::client(&config, "localhost").unwrap());
        while self.tls.as_ref().unwrap().is_handshaking() {
            self.flush();
            assert!(self.fill(), "closed during the handshake");
        }
        self.flush();
    }

    #[cfg(not(feature = "tls"))]
    fn shake_hands(&mut self) {
        panic!("built without TLS");
    }

    /// Send what TLS has produced.
    #[cfg(feature = "tls")]
    fn flush(&mut self) {
        let out = std::mem::take(self.tls.as_mut().unwrap().outgoing());
        self.tcp.write_all(&out).unwrap();
    }

    fn send(&mut self, bytes: &[u8]) {
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            assert!(tls.write(bytes));
            return self.flush();
        }
        self.tcp.write_all(bytes).unwrap();
    }

    /// Say that nothing more will be sent, and stay for the answer.
    fn finish_sending(&mut self) {
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            tls.send_close_notify();
            self.flush();
        }
        self.tcp.shutdown(Shutdown::Write).unwrap();
    }

    /// Read what has arrived. False at the end of the connection.
    fn fill(&mut self) -> bool {
        let mut piece = [0; 16 * 1024];
        let n = match self.tcp.read(&mut piece) {
            Ok(n) => n,
            Err(error) if error.kind() == ErrorKind::ConnectionReset => 0,
            Err(error) => panic!("nothing came: {error}"),
        };
        #[cfg(feature = "tls")]
        if let Some(tls) = &mut self.tls {
            tls.read_tls(&piece[..n]).unwrap();
            self.got.append(tls.plaintext());
            return n > 0;
        }
        self.got.extend_from_slice(&piece[..n]);
        n > 0
    }

    /// Wait for the end of the connection, before which nothing may come.
    fn expect_end(&mut self) {
        while self.fill() {}
        assert_eq!(String::from_utf8_lossy(&self.got), "");
    }

    /// Wait for a response without a body that starts with `start`.
    fn expect_head(&mut self, start: &str) {
        while !self.got.ends_with(b"\r\n\r\n") {
            assert!(self.fill(), "closed before the head was complete");
        }
        let head = String::from_utf8(std::mem::take(&mut self.got)).unwrap();
        assert!(head.starts_with(start), "{head}");
    }

    /// Read the body of one answer.
    fn answer(&mut self) -> String {
        loop {
            if let Some(end) = self.got.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8(self.got[..end].to_vec()).unwrap();
                assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .map(|n| n.parse::<usize>().unwrap())
                    .unwrap();
                let (start, end) = (end + 4, end + 4 + length);
                if self.got.len() >= end {
                    let body = String::from_utf8(self.got[start..end].to_vec()).unwrap();
                    self.got.drain(..end);
                    return body;
                }
            }
            assert!(self.fill(), "closed before the answer was complete");
        }
    }
}

/// A request that is number `n`, with a body unless `body` is zero. Below
/// `/offer` the client says that it would rather speak HTTP/2, as some do
/// by default.
fn request(path: &str, n: usize, body: usize) -> Vec<u8> {
    let method = if body == 0 { "GET" } else { "POST" };
    let mut out = format!("{method} {path}?n={n} HTTP/1.1\r\nHost: localhost\r\n").into_bytes();
    if path.contains("/offer/") {
        out.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: h2c\r\n");
    }
    if body > 0 {
        write!(out, "Content-Length: {body}\r\n").unwrap();
    }
    out.extend_from_slice(b"\r\n");
    out.resize(out.len() + body, b'x');
    out
}

fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "waited in vain for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Requests whose handlers never end.
fn endless() -> Vec<Vec<u8>> {
    let mut requests = Vec::new();
    for path in [
        "/never",
        "/stream/never",
        "/stream/unread/never",
        "/offer/never",
        "/stream/offer/never",
    ] {
        requests.push(request(path, 0, 0));
        requests.push(request(path, 0, 5));
        for (version, more, body) in [
            (
                "1.1",
                "Transfer-Encoding: chunked",
                "5\r\nhello\r\n0\r\n\r\n",
            ),
            ("1.1", "Connection: close", ""),
            ("1.0", "Accept: */*", ""),
        ] {
            requests.push(
                format!("GET {path} HTTP/{version}\r\nHost: localhost\r\n{more}\r\n\r\n{body}")
                    .into_bytes(),
            );
        }
    }
    requests
}

#[test]
fn a_handler_is_dropped_when_its_client_leaves() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        for (i, request) in endless().iter().enumerate() {
            let what = String::from_utf8_lossy(request);
            let mut client = Client::connect(&server, secure);
            client.send(request);
            until(&format!("the start of {what}"), || seen.started() > i);
            assert_eq!(seen.dropped(), i, "{what}");
            drop(client);
            until(&format!("the end of {what}"), || seen.dropped() > i);
        }
        server.stop();
    }
}

#[test]
fn a_client_that_leaves_later_is_noticed_too() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        for (i, path) in ["/never", "/stream/never"].iter().enumerate() {
            // The connection has been in use, by handlers that had to wait
            // and by ones that did not.
            let mut client = Client::connect(&server, secure);
            for (n, (path, body)) in [
                ("/turn", 0),
                ("/stream/turn", 1),
                ("/now", 2),
                ("/stream/offer/turn", 0),
                ("/stream/now", 4),
                ("/turn", 5),
            ]
            .iter()
            .enumerate()
            {
                client.send(&request(path, n, *body));
                assert_eq!(client.answer(), format!("n={n} {body}"));
            }
            client.send(&request(path, 0, 0));
            until("the start", || seen.started() == 7 * (i + 1));
            drop(client);
            until("the end", || seen.dropped() == i + 1);
        }
        server.stop();
    }
}

/// The start of a next request does not hide that there is nobody left to
/// answer.
#[test]
fn a_client_that_sends_more_and_leaves_is_noticed() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        let next = request("/now", 1, 100);
        let mut ends = 0;
        for path in ["/never", "/stream/never", "/stream/offer/never"] {
            for early in [&next[..], &next[..20], &next[..next.len() - 1]] {
                let mut client = Client::connect(&server, secure);
                client.send(&request(path, 0, 0));
                until("the start", || seen.started() == ends + 1);
                client.send(early);
                // So that it is read by itself, not together with the end.
                std::thread::sleep(Duration::from_millis(5));
                client.send(early);
                drop(client);
                ends += 1;
                until("the end", || seen.dropped() == ends);
            }
        }
        server.stop();
    }
}

#[test]
fn a_client_that_has_finished_sending_counts_as_gone() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        for (i, path) in ["/never", "/stream/never", "/stream/unread/never"]
            .iter()
            .enumerate()
        {
            let mut client = Client::connect(&server, secure);
            client.send(&request(path, 0, 3));
            client.finish_sending();
            until("the end", || seen.dropped() == i + 1);
            client.expect_end();
        }
        // Unless the answer is there as soon as the request is.
        for path in ["/now", "/stream/now", "/stream/unread/now"] {
            let mut client = Client::connect(&server, secure);
            client.send(&request(path, 7, 3));
            client.finish_sending();
            let body = if path.contains("unread") { 0 } else { 3 };
            assert_eq!(client.answer(), format!("n=7 {body}"));
            client.expect_end();
        }
        server.stop();
    }
}

#[test]
fn a_client_may_ask_before_it_sends_a_body() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        let mut client = Client::connect(&server, secure);
        let ask = |client: &mut Client, path: &str| {
            let head = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\n\
                 Expect: 100-continue\r\nContent-Length: 5\r\n\r\n"
            );
            client.send(head.as_bytes());
            client.expect_head("HTTP/1.1 100 ");
        };
        for path in ["/turn", "/stream/turn", "/turn", "/now", "/stream/turn"] {
            ask(&mut client, path);
            client.send(b"hello");
            assert_eq!(client.answer(), " 5");
        }
        for (i, path) in ["/never", "/stream/never"].iter().enumerate() {
            let mut client = Client::connect(&server, secure);
            ask(&mut client, path);
            client.send(b"hello");
            until("the start", || seen.started() == 6 + i);
            drop(client);
            until("the end", || seen.dropped() == i + 1);
        }
        server.stop();
    }
}

/// What arrives while a handler works may be for TLS alone, like the wish
/// for new keys here. That is neither a request nor the end.
#[cfg(feature = "tls")]
#[test]
fn a_client_may_change_keys_while_it_waits() {
    use kinetio_http_tls::rustls::{ClientConnection, StreamOwned};

    let (server, seen) = start(true);
    let roots = std::fs::read_to_string(common::fixture("ca.pem")).unwrap();
    let config = kinetio_http_tls::ClientConfig::with_roots_pem(&roots).unwrap();
    let name = "localhost".try_into().unwrap();
    let tls = ClientConnection::new(config.rustls().clone(), name).unwrap();
    let tcp = TcpStream::connect(server.addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut client = StreamOwned::new(tls, tcp);
    for (n, path) in ["/gate", "/stream/gate", "/gate"].iter().enumerate() {
        seen.open.store(false, Ordering::SeqCst);
        client.write_all(&request(path, n, 0)).unwrap();
        until("the start", || seen.started() == n + 1);
        client.conn.refresh_traffic_keys().unwrap();
        client.conn.write_tls(&mut client.sock).unwrap();
        // Time enough to read it.
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(seen.dropped(), 0);
        seen.open.store(true, Ordering::SeqCst);
        let mut got = Vec::new();
        while !got.ends_with(format!("n={n} 0").as_bytes()) {
            let mut piece = [0; 1024];
            let more = client.read(&mut piece).expect("no answer");
            assert!(more > 0, "closed before the answer was complete");
            got.extend_from_slice(&piece[..more]);
        }
    }
    server.stop();
}

/// Once protocols are switched the new one gets every byte that followed
/// the request, however early it came, and what their end means is up to it.
#[test]
fn a_switched_protocol_hears_all_and_the_end() {
    for &secure in SECURE {
        for path in ["/stream/offer/switch", "/stream/offer/gate/switch"] {
            let (server, seen) = start(secure);
            let mut client = Client::connect(&server, secure);
            client.send(&request("/turn", 1, 0));
            assert_eq!(client.answer(), "n=1 0");
            let mut start = request(path, 2, 0);
            start.extend_from_slice(b"with the request, ");
            client.send(&start);
            until("the start", || seen.started() == 2);
            for early in ["before ", "the answer, "] {
                std::thread::sleep(Duration::from_millis(5));
                client.send(early.as_bytes());
            }
            std::thread::sleep(Duration::from_millis(5));
            seen.open.store(true, Ordering::SeqCst);
            client.expect_head("HTTP/1.1 101 ");
            client.send(b"and after it");
            client.finish_sending();
            while client.fill() {}
            assert_eq!(
                String::from_utf8_lossy(&client.got),
                "with the request, before the answer, and after it",
                "{path}"
            );
            until("the end", || seen.done() == 2);
            server.stop();
        }
    }
}

/// What a handler does once its answer is complete does not depend on the
/// client, who may well be gone by then.
#[test]
fn work_after_the_answer_goes_on() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        let mut client = Client::connect(&server, secure);
        client.send(&request("/stream/after", 0, 4));
        assert_eq!(client.answer(), "n=0 4");
        drop(client);
        // Time enough to notice.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!((seen.done(), seen.dropped()), (1, 0));
        seen.open.store(true, Ordering::SeqCst);
        until("the work to be done", || seen.done() == 2);
        server.stop();
    }
}

#[test]
fn requests_sent_early_are_answered_in_turn() {
    for &secure in SECURE {
        for first in [
            "/gate",
            "/stream/gate",
            "/stream/unread/gate",
            "/stream/offer/gate",
        ] {
            let (server, seen) = start(secure);
            let mut client = Client::connect(&server, secure);
            client.send(&request(first, 0, 0));
            until("the start", || seen.started() == 1);

            // Small ones, ones that are larger than all that is read while
            // the first is being handled, and one that is not complete.
            let early = [
                ("/now", 0),
                ("/stream/now", 3),
                ("/turn", 5),
                ("/stream/turn", 0),
                ("/turn", 50_000),
                ("/stream/turn", 50_000),
                ("/stream/offer/turn", 0),
                ("/now", 1),
            ];
            for (i, (path, body)) in early.iter().enumerate() {
                client.send(&request(path, i + 1, *body));
            }
            let last = request("/stream/turn", 9, 10);
            let (some, rest) = last.split_at(last.len() - 15);
            client.send(some);
            std::thread::sleep(Duration::from_millis(5));
            assert_eq!(seen.started(), 1);

            seen.open.store(true, Ordering::SeqCst);
            assert_eq!(client.answer(), "n=0 0");
            for (i, (_, body)) in early.iter().enumerate() {
                assert_eq!(client.answer(), format!("n={} {body}", i + 1));
            }
            client.send(rest);
            assert_eq!(client.answer(), "n=9 10");
            assert_eq!(seen.dropped(), 0);
            server.stop();
        }
    }
}

#[test]
fn many_requests_in_a_row_on_one_connection() {
    for &secure in SECURE {
        let (server, seen) = start(secure);
        let mut client = Client::connect(&server, secure);
        // Bodies up to more than one read brings.
        let kinds = [
            ("/turn", 0),
            ("/stream/turn", 0),
            ("/turn", 20_000),
            ("/turn", 0),
            ("/now", 0),
            ("/stream/turn", 20_000),
            ("/stream/now", 10),
            ("/stream/offer/turn", 0),
            ("/stream/offer/now", 0),
            ("/stream/turn", 10),
        ];
        let rounds = 80;
        for n in 0..kinds.len() * rounds {
            let (path, body) = kinds[n % kinds.len()];
            client.send(&request(path, n, body));
            assert_eq!(client.answer(), format!("n={n} {body}"), "{path}");
        }
        // And two at a time.
        for n in 0..kinds.len() * rounds {
            let (first, second) = (
                kinds[n % kinds.len()],
                kinds[(n / kinds.len()) % kinds.len()],
            );
            let mut both = request(first.0, n, first.1);
            both.append(&mut request(second.0, n, second.1));
            client.send(&both);
            for (path, body) in [first, second] {
                assert_eq!(client.answer(), format!("n={n} {body}"), "{path}");
            }
        }
        assert_eq!((seen.dropped(), seen.done()), (0, seen.started()));
        server.stop();
    }
}
