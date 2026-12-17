//! The rustls wrapper against independent clients over real sockets: OpenSSL
//! (`openssl s_client`) and Go's `crypto/tls`. Each test is skipped where
//! its client is not installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use kinetio_http_tls::{Connection, Error, ServerConfig};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn config() -> ServerConfig {
    let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    ServerConfig::from_pem(&certificate, &key)
        .unwrap()
        .alpn(&[b"h2", b"http/1.1"])
        .unwrap()
}

fn connection() -> Connection {
    Connection::server(&config()).unwrap()
}

/// What one served connection ended with.
#[derive(Debug)]
struct Outcome {
    result: Result<(), Error>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    received: usize,
}

/// Serve one connection: echo every byte back, upper-cased, until the
/// peer closes. A line reading `big N` is answered with N bytes of `z`.
fn serve(stream: TcpStream) -> Outcome {
    serve_with(stream, usize::MAX, false)
}

/// As [`serve`], handing the connection at most `step` bytes at a time,
/// and with `corrupt` flipping a bit in the first record that arrives
/// once the handshake is done.
fn serve_with(mut stream: TcpStream, step: usize, mut corrupt: bool) -> Outcome {
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut tls = connection();
    let mut buf = vec![0u8; 8192];
    let mut received = 0;
    let result = loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => break Ok(()),
            Ok(n) => n,
        };
        if corrupt && !tls.is_handshaking() {
            buf[n - 1] ^= 0x01;
            corrupt = false;
        }
        let result = buf[..n]
            .chunks(step.min(n))
            .try_for_each(|piece| tls.read_tls(piece));
        if result.is_ok() {
            let data = std::mem::take(tls.plaintext());
            received += data.len();
            if let Some(count) = std::str::from_utf8(&data)
                .ok()
                .and_then(|text| text.trim().strip_prefix("big "))
                .and_then(|count| count.parse::<usize>().ok())
            {
                assert!(tls.write(&vec![b'z'; count]));
            } else if !data.is_empty() {
                assert!(tls.write(&data.to_ascii_uppercase()));
            }
            if tls.peer_closed() {
                tls.send_close_notify();
            }
        }
        let _ = stream.write_all(&std::mem::take(tls.outgoing()));
        if result.is_err() || tls.peer_closed() {
            break result;
        }
    };
    Outcome {
        result,
        alpn: tls.alpn_protocol().map(<[u8]>::to_vec),
        server_name: tls.server_name().map(str::to_owned),
        received,
    }
}

/// Accept one connection, failing the test (not hanging it) if the client
/// never arrives.
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("no client connected: {error}"),
        }
    }
}

fn listen() -> (SocketAddr, std::thread::JoinHandle<Outcome>) {
    listen_with(usize::MAX, false)
}

fn listen_with(step: usize, corrupt: bool) -> (SocketAddr, std::thread::JoinHandle<Outcome>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = std::thread::spawn(move || serve_with(accept(&listener), step, corrupt));
    (addr, thread)
}

fn have(program: &str, arg: &str) -> bool {
    let found = Command::new(program).arg(arg).output().is_ok();
    if !found {
        eprintln!("skipped: {program} is not installed");
    }
    found
}

/// Run `openssl s_client` with `args`, feed it `input`, and return what it
/// printed (stdout and stderr together) and whether it exited cleanly.
fn s_client(addr: SocketAddr, args: &[&str], input: &[u8]) -> (String, bool) {
    let mut child = Command::new("openssl")
        .args(["s_client", "-connect", &addr.to_string()])
        .args(["-CAfile", fixture("cert.pem").to_str().unwrap()])
        .args(["-verify_return_error", "-servername", "localhost"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // Give the handshake time to finish before the input (and the end of
    // input, which makes s_client close) arrives.
    std::thread::sleep(Duration::from_millis(500));
    for line in input.split_inclusive(|&b| b == b'\n') {
        let _ = stdin.write_all(line);
        std::thread::sleep(Duration::from_millis(200));
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (text, output.status.success())
}

#[test]
fn openssl_handshake_and_echo() {
    if !have("openssl", "version") {
        return;
    }
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-alpn", "http/1.1,h2"], b"hello tls\n");
    let outcome = server.join().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("Verify return code: 0 (ok)"), "{text}");
    assert!(text.contains("TLSv1.3"), "{text}");
    assert!(text.contains("ALPN protocol: h2"), "{text}");
    assert!(text.contains("HELLO TLS"), "{text}");
    assert_eq!(outcome.result, Ok(()));
    assert_eq!(outcome.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(outcome.server_name.as_deref(), Some("localhost"));
    assert_eq!(outcome.received, 10);
}

#[test]
fn openssl_key_update() {
    if !have("openssl", "version") {
        return;
    }
    // In s_client a line reading "K" requests a key update in both
    // directions, and "k" updates only the client's.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &[], b"one\nK\ntwo\nk\nthree\nK\nfour\n");
    let outcome = server.join().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("KEYUPDATE"), "{text}");
    for word in ["ONE", "TWO", "THREE", "FOUR"] {
        assert!(text.contains(word), "missing {word}: {text}");
    }
    assert_eq!(outcome.result, Ok(()));
}

#[test]
fn go_client() {
    if !have("go", "version") {
        return;
    }
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/go-client");
    let client = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tls-go-client");
    let build = Command::new("go")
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

    // The client makes several connections, one after another.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server =
        std::thread::spawn(move || (0..3).map(|_| serve(accept(&listener))).collect::<Vec<_>>());
    let run = Command::new(&client)
        .arg(addr.to_string())
        .arg(fixture("cert.pem"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && stdout.trim_end().ends_with("PASS"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let outcomes = server.join().unwrap();
    assert!(outcomes.iter().all(|o| o.result == Ok(())), "{outcomes:?}");
    assert_eq!(outcomes[0].alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(outcomes[1].alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(outcomes[2].alpn, None);
}

#[test]
fn openssl_one_byte_at_a_time() {
    if !have("openssl", "version") {
        return;
    }
    // Records and handshake messages arrive split at every possible
    // point.
    let (addr, server) = listen_with(1, false);
    let (text, ok) = s_client(addr, &[], b"slowly\nK\nagain\n");
    let outcome = server.join().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("SLOWLY") && text.contains("AGAIN"), "{text}");
    assert_eq!(outcome.result, Ok(()));
}

#[test]
fn tampered_record_is_rejected() {
    if !have("openssl", "version") {
        return;
    }
    let (addr, server) = listen_with(usize::MAX, true);
    let (text, _) = s_client(addr, &[], b"this record gets a flipped bit\n");
    let outcome = server.join().unwrap();
    assert_eq!(outcome.result, Err(Error::DecryptError));
    assert_eq!(outcome.received, 0);
    assert!(text.contains("bad record mac"), "{text}");
}

/// The alert, if any, that `outgoing` ends with, read as plaintext.

#[test]
fn every_key_type_loads() {
    let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
    for key in ["pkcs8.pem", "sec1.pem"] {
        let key = std::fs::read_to_string(fixture(key)).unwrap();
        assert!(ServerConfig::from_pem(&certificate, &key).is_ok());
    }
    // A key that is not the certificate's, and text that is no key or
    // certificate at all.
    for key in ["rsa.pem", "p384.pem"] {
        let key = std::fs::read_to_string(fixture(key)).unwrap();
        assert!(ServerConfig::from_pem(&certificate, &key).is_err(), "{key}");
    }
    assert!(ServerConfig::from_pem(&certificate, "nothing").is_err());
    assert!(ServerConfig::from_pem("nothing", "nothing").is_err());
}

#[test]
fn rejects_what_is_not_tls() {
    for input in [
        &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..],
        &[0xff; 600],
    ] {
        let mut tls = connection();
        assert!(tls.read_tls(input).is_err());
        assert!(!tls.write(b"data"));
        assert!(tls.plaintext().is_empty());
        // The failure is permanent.
        assert!(tls.read_tls(b"more").is_err());
    }
}

#[test]
fn client_roots_load() {
    let ca = std::fs::read_to_string(fixture("ca.pem")).unwrap();
    assert!(kinetio_http_tls::ClientConfig::with_roots_pem(&ca).is_ok());
    assert!(kinetio_http_tls::ClientConfig::with_roots_pem("no certificates here").is_err());
    // Wherever the system keeps a bundle, it loads.
    if std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
        kinetio_http_tls::ClientConfig::system().unwrap();
    }
}
