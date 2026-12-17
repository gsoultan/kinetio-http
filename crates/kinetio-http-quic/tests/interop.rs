//! The QUIC connection against quic-go over real UDP sockets: an echo
//! server driven from a plain blocking loop. Skipped where Go is not
//! installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kinetio_http_quic::conn::{default_limits, Closed, Connection, Event, CID_LEN};
use kinetio_http_quic::packet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kinetio-http-tls/tests/fixtures")
        .join(name)
}

fn tls_config() -> Arc<rustls::ServerConfig> {
    let chain: Vec<_> = CertificateDer::pem_file_iter(fixture("cert.pem"))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(fixture("pkcs8.pem")).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"echo".to_vec()];
    Arc::new(config)
}

/// What the server saw of one connection.
#[derive(Debug, Default)]
struct Outcome {
    closed: Option<Closed>,
    streams: usize,
    received: usize,
    sent: usize,
    dropped: usize,
    stopped: usize,
    resets: usize,
}

/// The echo application: every stream's bytes go back upper-cased.
#[derive(Default)]
struct Echo {
    /// Bytes read from a stream that it has not yet accepted back.
    pending: HashMap<u64, (Vec<u8>, bool)>,
    outcome: Outcome,
}

impl Echo {
    fn pump(&mut self, conn: &mut Connection, id: u64) {
        loop {
            if let Some((data, fin)) = self.pending.get_mut(&id) {
                let Ok(n) = conn.stream_write(id, data) else {
                    self.pending.remove(&id);
                    return;
                };
                data.drain(..n);
                if !data.is_empty() {
                    return; // Wait for room.
                }
                if *fin {
                    conn.stream_finish(id).unwrap();
                    self.pending.remove(&id);
                    self.outcome.streams += 1;
                    return;
                }
            }
            let mut data = Vec::new();
            match conn.stream_read(id, &mut data) {
                Ok((0, false)) => return,
                Ok((n, fin)) => {
                    self.outcome.received += n;
                    data.make_ascii_uppercase();
                    self.pending.insert(id, (data, fin));
                }
                Err(_) => {
                    self.outcome.resets += 1;
                    self.pending.remove(&id);
                    let _ = conn.stream_reset(id, 9);
                    return;
                }
            }
        }
    }

    fn handle(&mut self, conn: &mut Connection, event: Event) {
        match event {
            Event::Established => {
                let id = conn.open_uni().unwrap();
                assert_eq!(conn.stream_write(id, b"hello from tachyon"), Ok(18));
                conn.stream_finish(id).unwrap();
            }
            Event::Readable(id) | Event::Writable(id) => self.pump(conn, id),
            Event::Stopped { id, .. } => {
                self.outcome.stopped += 1;
                self.pending.remove(&id);
            }
            Event::Closed(closed) => self.outcome.closed = Some(closed),
        }
    }
}

/// Serve one connection on `socket` until it is over. Every `drop_every`th
/// datagram in each direction is thrown away (zero for none).
fn serve(socket: UdpSocket, drop_every: usize) -> Outcome {
    let epoch = Instant::now();
    let now = || epoch.elapsed().as_micros() as u64;
    let mut buf = vec![0u8; 2048];
    let mut out = Vec::new();
    let mut echo = Echo::default();
    let mut connection: Option<(Connection, SocketAddr)> = None;
    let (mut seen_in, mut seen_out) = (0usize, 0usize);
    let give_up = Instant::now() + Duration::from_secs(120);

    loop {
        assert!(Instant::now() < give_up, "the connection never ended");
        // Wait for a datagram or the connection's deadline.
        let wait = match &connection {
            Some((conn, _)) => match conn.deadline() {
                Some(deadline) => Duration::from_micros(deadline.saturating_sub(now()).max(1)),
                None => break,
            },
            None => Duration::from_secs(30),
        };
        socket.set_read_timeout(Some(wait)).unwrap();
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                seen_in += 1;
                let lost = drop_every != 0 && seen_in % drop_every == 0;
                if lost {
                    echo.outcome.dropped += 1;
                } else {
                    if connection.is_none() {
                        let header = packet::parse(&buf[..len], CID_LEN).unwrap();
                        assert!(len >= 1200, "a first datagram of {len} bytes");
                        let conn = Connection::accept(
                            tls_config(),
                            default_limits(),
                            header.dcid,
                            header.scid,
                            *b"tachyon!",
                            now(),
                        )
                        .unwrap();
                        connection = Some((conn, from));
                    }
                    let (conn, _) = connection.as_mut().unwrap();
                    conn.receive(now(), &mut buf[..len]);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => panic!("recv: {error}"),
        }
        let Some((conn, peer)) = connection.as_mut() else {
            continue;
        };
        conn.on_timeout(now());
        while let Some(event) = conn.poll_event() {
            echo.handle(conn, event);
        }
        loop {
            out.clear();
            if !conn.transmit(now(), &mut out) {
                break;
            }
            assert!(out.len() <= 1200);
            seen_out += 1;
            echo.outcome.sent += 1;
            if drop_every != 0 && seen_out % drop_every == 0 {
                echo.outcome.dropped += 1;
            } else {
                socket.send_to(&out, *peer).unwrap();
            }
        }
        if conn.is_closed() {
            break;
        }
    }
    echo.outcome
}

/// Build the Go client once, however many tests want it.
fn go_client() -> Option<PathBuf> {
    static BUILT: Mutex<Option<Option<PathBuf>>> = Mutex::new(None);
    let mut built = BUILT.lock().unwrap();
    if let Some(client) = built.as_ref() {
        return client.clone();
    }
    let client = if Command::new("go").arg("version").output().is_ok() {
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/quic-go-client");
        let binary = Path::new(env!("CARGO_TARGET_TMPDIR")).join("quic-go-client");
        let build = Command::new("go")
            .args(["build", "-o"])
            .arg(&binary)
            .arg(".")
            .current_dir(&source)
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        Some(binary)
    } else {
        eprintln!("skipped: go is not installed");
        None
    };
    *built = Some(client.clone());
    client
}

fn run(drop_every: usize) {
    let Some(client) = go_client() else {
        return;
    };
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || serve(socket, drop_every));
    let output = Command::new(client)
        .arg(addr.to_string())
        .arg(fixture("cert.pem"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.trim_end().ends_with("PASS"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let outcome = server.join().unwrap();
    let by_peer = Some(Closed::ByPeer {
        code: 0,
        application: true,
    });
    // The client says goodbye once and exits. When that one datagram is
    // among those thrown away, the idle timeout is what ends things.
    let lost_goodbye = drop_every != 0 && outcome.closed == Some(Closed::TimedOut);
    assert!(outcome.closed == by_peer || lost_goodbye, "{outcome:?}");
    // The small, empty and large echoes, 350 in a row, 60 side by side
    // and the one after the cancelled stream.
    assert_eq!(outcome.streams, 3 + 350 + 60 + 1, "{outcome:?}");
    assert!(outcome.received > 6 << 20, "{outcome:?}");
    if drop_every != 0 {
        assert!(outcome.dropped > 50, "{outcome:?}");
    }
    eprintln!("{outcome:?}");
}

#[test]
fn quic_go_echo() {
    run(0);
}

#[test]
fn quic_go_echo_with_loss() {
    run(25);
}

#[test]
fn quic_go_echo_with_heavy_loss() {
    run(10);
}
