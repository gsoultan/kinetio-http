//! The TLS server against independent clients over real sockets: OpenSSL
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
use std::sync::Arc;
use std::time::Duration;

use tachyon_crypto::random;
use tachyon_tls::{AlertDescription, Error, ServerConfig, ServerConnection};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tachyon-crypto/tests/fixtures")
        .join(name)
}

fn config() -> Arc<ServerConfig> {
    let certificate = std::fs::read_to_string(fixture("cert.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    Arc::new(
        ServerConfig::from_pem(&certificate, &key)
            .unwrap()
            .alpn(&[b"h2", b"http/1.1"])
            .unwrap(),
    )
}

fn connection() -> ServerConnection {
    let (mut ephemeral, mut server_random) = ([0u8; 32], [0u8; 32]);
    random::fill(&mut ephemeral).unwrap();
    random::fill(&mut server_random).unwrap();
    ServerConnection::new(config(), ephemeral, server_random)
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
    assert!(text.contains("TLS_CHACHA20_POLY1305_SHA256"), "{text}");
    assert!(text.contains("ALPN protocol: h2"), "{text}");
    assert!(text.contains("HELLO TLS"), "{text}");
    assert_eq!(outcome.result, Ok(()));
    assert_eq!(outcome.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(outcome.server_name.as_deref(), Some("localhost"));
    assert_eq!(outcome.received, 10);
}

#[test]
fn openssl_hello_retry_request() {
    if !have("openssl", "version") {
        return;
    }
    // With P-256 first, the client sends a share only for P-256 and the
    // server has to ask for X25519.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-groups", "P-256:X25519"], b"after retry\n");
    let outcome = server.join().unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("Verify return code: 0 (ok)"), "{text}");
    assert!(text.contains("AFTER RETRY"), "{text}");
    assert_eq!(outcome.result, Ok(()));
    assert_eq!(outcome.alpn, None);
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
fn openssl_refusals() {
    if !have("openssl", "version") {
        return;
    }
    // TLS 1.2 only.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-tls1_2"], b"");
    assert!(!ok, "{text}");
    assert!(text.contains("alert protocol version"), "{text}");
    assert_eq!(
        server.join().unwrap().result,
        Err(Error::Fatal(AlertDescription::ProtocolVersion))
    );

    // No cipher suite in common.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-ciphersuites", "TLS_AES_128_GCM_SHA256"], b"");
    assert!(!ok, "{text}");
    assert!(text.contains("alert handshake failure"), "{text}");
    assert_eq!(
        server.join().unwrap().result,
        Err(Error::Fatal(AlertDescription::HandshakeFailure))
    );

    // No key exchange group in common.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-groups", "P-256"], b"");
    assert!(!ok, "{text}");
    assert_eq!(
        server.join().unwrap().result,
        Err(Error::Fatal(AlertDescription::HandshakeFailure))
    );

    // No application protocol in common.
    let (addr, server) = listen();
    let (text, ok) = s_client(addr, &["-alpn", "spdy/3"], b"");
    assert!(!ok, "{text}");
    assert!(
        text.contains("no application protocol") || text.contains("alert number 120"),
        "{text}"
    );
    assert_eq!(
        server.join().unwrap().result,
        Err(Error::Fatal(AlertDescription::NoApplicationProtocol))
    );

    // A client that does not trust the certificate says so and leaves.
    let (addr, server) = listen();
    let output = Command::new("openssl")
        .args(["s_client", "-connect", &addr.to_string()])
        .args(["-verify_return_error", "-no-CAfile", "-no-CApath"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let outcome = server.join().unwrap();
    assert!(
        !output.status.success() && matches!(outcome.result, Err(Error::PeerAlert(_))),
        "{outcome:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
    // point, including across the retry.
    let (addr, server) = listen_with(1, false);
    let (text, ok) = s_client(addr, &["-groups", "P-256:X25519"], b"slowly\nK\nagain\n");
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
    assert_eq!(
        outcome.result,
        Err(Error::Fatal(AlertDescription::BadRecordMac))
    );
    assert_eq!(outcome.received, 0);
    assert!(text.contains("bad record mac"), "{text}");
}

/// The alert, if any, that `outgoing` ends with, read as plaintext.
fn plain_alert(tls: &mut ServerConnection) -> Option<u8> {
    match tls.outgoing().as_slice() {
        [.., 21, 3, 3, 0, 2, 2, code] => Some(*code),
        _ => None,
    }
}

#[test]
fn rejects_what_is_not_tls() {
    // Plain HTTP sent to the TLS port is refused on the first bytes.
    let mut tls = connection();
    assert_eq!(
        tls.read_tls(b"GET / HTTP/1.1\r\n"),
        Err(Error::Fatal(AlertDescription::UnexpectedMessage))
    );
    assert_eq!(plain_alert(&mut tls), Some(10));
    // The failure is permanent and nothing more is produced.
    let sent = tls.outgoing().len();
    assert!(tls.read_tls(&[22, 3, 1, 0, 0]).is_err());
    assert!(!tls.write(b"data"));
    tls.send_close_notify();
    assert_eq!(tls.outgoing().len(), sent);

    // A record longer than the protocol allows, refused before its body.
    let mut tls = connection();
    assert_eq!(
        tls.read_tls(&[22, 3, 1, 0x40, 0x01]),
        Err(Error::Fatal(AlertDescription::RecordOverflow))
    );

    // A handshake message that claims to be enormous.
    let mut tls = connection();
    assert_eq!(
        tls.read_tls(&[22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff]),
        Err(Error::Fatal(AlertDescription::DecodeError))
    );

    // Something other than a ClientHello first.
    let mut tls = connection();
    assert_eq!(
        tls.read_tls(&[22, 3, 1, 0, 4, 20, 0, 0, 0]),
        Err(Error::Fatal(AlertDescription::UnexpectedMessage))
    );

    // Application data, or a ChangeCipherSpec, before any handshake.
    for kind in [23, 20] {
        let mut tls = connection();
        assert_eq!(
            tls.read_tls(&[kind, 3, 3, 0, 1, 1]),
            Err(Error::Fatal(AlertDescription::UnexpectedMessage))
        );
    }

    // Writing before the handshake does nothing.
    let mut tls = connection();
    assert!(!tls.write(b"too early"));
    assert!(tls.outgoing().is_empty());
}

/// Capture a real ClientHello from OpenSSL.
fn real_client_hello() -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut child = Command::new("openssl")
        .args(["s_client", "-connect", &addr.to_string()])
        .args(["-alpn", "h2", "-servername", "localhost"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stream = accept(&listener);
    let mut hello = vec![0u8; 4096];
    let n = stream.read(&mut hello).unwrap();
    hello.truncate(n);
    drop(stream);
    let _ = child.kill();
    let _ = child.wait();
    hello
}

#[test]
fn mangled_client_hellos_never_panic() {
    if !have("openssl", "version") {
        return;
    }
    let hello = real_client_hello();
    // The untouched hello is answered with a full flight.
    let mut tls = connection();
    assert_eq!(tls.read_tls(&hello), Ok(()));
    assert!(tls.outgoing().len() > 500);
    assert!(tls.is_handshaking());

    // Every truncation simply waits for more.
    for cut in 0..hello.len() {
        let mut tls = connection();
        assert_eq!(tls.read_tls(&hello[..cut]), Ok(()), "cut at {cut}");
        assert!(tls.outgoing().is_empty());
    }
    // Every single-byte change either still parses or is refused with an
    // alert; none may panic, and none may be accepted with a bad length.
    let mut refused = 0;
    for at in 0..hello.len() {
        for flip in [0x01, 0x80, 0xff] {
            let mut mangled = hello.clone();
            mangled[at] ^= flip;
            let mut tls = connection();
            if tls.read_tls(&mangled).is_err() {
                refused += 1;
                assert!(plain_alert(&mut tls).is_some(), "byte {at} ^ {flip:#x}");
            }
        }
    }
    assert!(refused > hello.len() / 4, "only {refused} refused");

    // A second ClientHello after the first is not allowed.
    let mut tls = connection();
    assert_eq!(tls.read_tls(&hello), Ok(()));
    assert!(tls.read_tls(&hello).is_err());
}
