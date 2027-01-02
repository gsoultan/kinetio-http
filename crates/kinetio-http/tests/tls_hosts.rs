//! Hosts with TLS settings of their own, and what a handler learns of the
//! connection: curl over HTTP/1.1 and HTTP/2, quic-go over HTTP/3. Each
//! part is skipped where its client is not installed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{fixture, TestServer};
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::tls::{Choice, ServerConfig};
use kinetio_http::{Config, HeaderList, Request, Response, Service, StatusCode};
use kinetio_http_tls::rustls;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn plain() -> ServerConfig {
    let read = |name| std::fs::read_to_string(fixture(name)).unwrap();
    ServerConfig::from_pem(&read("cert.pem"), &read("pkcs8.pem"))
        .unwrap()
        .alpn(&[b"h2", b"http/1.1"])
        .unwrap()
}

/// Only for a client with a certificate of `client-ca.pem`.
fn strict() -> ServerConfig {
    let load = |name| CertificateDer::pem_file_iter(fixture(name)).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for root in load("client-ca.pem") {
        roots.add(root.unwrap()).unwrap();
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    );
    let key = PrivateKeyDer::from_pem_file(fixture("pkcs8.pem")).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier.build().unwrap())
        .with_single_cert(load("cert.pem").map(Result::unwrap).collect(), key)
        .unwrap();
    ServerConfig::from_rustls(config)
        .alpn(&[b"h2", b"http/1.1"])
        .unwrap()
}

fn hosts() -> Arc<ServerConfig> {
    let (strict, other) = (strict(), plain());
    Arc::new(plain().choose_with(move |hello| {
        let quic = if hello.is_quic() { " over QUIC" } else { "" };
        match hello.server_name()? {
            "strict.test" => {
                Some(Choice::new(&strict).mark(Arc::new(format!("needs a certificate{quic}"))))
            }
            "plain.test" => {
                Some(Choice::new(&other).mark(Arc::new(format!("needs nothing{quic}"))))
            }
            _ => None,
        }
    }))
}

/// Says what it knows of the connection, at `/stream` as a stream.
struct Who;

fn who(request: &Request<'_>) -> String {
    let tls = request.tls().unwrap();
    let certificate = tls.certificates.first().map_or(0, Vec::len);
    format!(
        "{} {} {} {:x} {certificate}",
        tls.server_name.as_deref().unwrap_or("-"),
        tls.mark::<String>().unwrap(),
        tls.certificates.len(),
        tls.version,
    )
}

impl Service for Who {
    async fn call(&self, request: Request<'_>) -> Response {
        Response::text(who(&request))
    }

    fn is_stream(&self, request: &Request<'_>) -> bool {
        // What it is told here is what the handler will be told.
        assert!(!who(request).is_empty());
        request.path() == "/stream"
    }

    async fn call_stream(&self, request: Request<'_>, _: BodyReader, mut to: ResponseWriter) {
        let text = who(&request);
        to.send_head(StatusCode::OK, HeaderList::new());
        to.write(text.as_bytes()).await.unwrap();
        to.finish(None);
    }
}

/// The length of the client's own certificate.
fn own() -> usize {
    let mut all = CertificateDer::pem_file_iter(fixture("client.pem")).unwrap();
    all.next().unwrap().unwrap().len()
}

/// What curl gets from `host`, or that it got nothing. `None` without curl.
fn curl(server: &TestServer, host: &str, path: &str, args: &[&str]) -> Option<Option<String>> {
    let port = server.addr.port();
    let run = Command::new("curl")
        .args([
            "--silent",
            "--noproxy",
            "*",
            "--insecure",
            "--max-time",
            "20",
        ])
        .args(["--resolve", &format!("{host}:{port}:127.0.0.1")])
        .args(args)
        .arg(format!("https://{host}:{port}{path}"))
        .output()
        .ok()?;
    let body = String::from_utf8_lossy(&run.stdout).into_owned();
    Some(run.status.success().then_some(body))
}

#[test]
fn a_handler_knows_the_host_and_the_client() {
    let server = TestServer::start_tls_hosts(Config::default());
    let (certificate, key) = (fixture("client.pem"), fixture("pkcs8.pem"));
    let with = [
        "--cert",
        certificate.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ];
    for version in ["--http1.1", "--http2"] {
        for path in ["/", "/stream"] {
            let args = [&with[..], &[version]].concat();
            let Some(answer) = curl(&server, "strict.test", path, &args) else {
                eprintln!("skipped: curl is not installed");
                return;
            };
            let expected = format!("strict.test needs a certificate 2 304 {}", own());
            assert_eq!(answer, Some(expected), "{version} {path}");
            let answer = curl(&server, "plain.test", path, &args).unwrap();
            let expected = "plain.test needs nothing 0 304 0".to_owned();
            assert_eq!(answer, Some(expected), "{version} {path}");
        }
        assert_eq!(curl(&server, "strict.test", "/", &[version]), Some(None));
        assert_eq!(curl(&server, "other.test", "/", &[version]), Some(None));
    }
    let answer = curl(&server, "plain.test", "/", &["--tls-max", "1.2"]).unwrap();
    assert_eq!(answer, Some("plain.test needs nothing 0 303 0".to_owned()));
    server.stop();
}

impl TestServer {
    fn start_tls_hosts(config: Config) -> TestServer {
        TestServer::start_with(config, hosts(), || Who)
    }
}

/// A client that stops in the middle of its handshake, or never begins it,
/// is not waited for as long as one that rests between requests.
#[test]
fn a_handshake_has_to_end_in_time() {
    let mut config = Config::default();
    config.handshake_timeout = Duration::from_millis(300);
    for server in [
        TestServer::start_tls_hosts(config),
        TestServer::start_tls(config, || Who),
    ] {
        for begun in [&b""[..], &[22, 3, 1, 2, 0, 1, 0, 1]] {
            let mut client = TcpStream::connect(server.addr).unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            client.write_all(begun).unwrap();
            let start = Instant::now();
            let end = client.read_to_end(&mut Vec::new());
            assert!(end.is_ok(), "{end:?}");
            assert!(start.elapsed() > Duration::from_millis(200));
        }
        server.stop();
    }
}

#[cfg(feature = "http3")]
mod http3 {
    use kinetio_http::ConnectionLimit;

    use super::*;

    #[test]
    fn a_handler_knows_the_same_over_http3() {
        let Some(client) = common::go_client() else {
            return;
        };
        let server = TestServer::start_h3_with(Config::default(), hosts(), || Who);
        let ask = |host: &str, certificate: &str| {
            let run = Command::new(&client)
                .arg(format!("localhost:{}", server.addr.port()))
                .args([host, "who", certificate])
                .arg(fixture("pkcs8.pem"))
                .output()
                .unwrap();
            (run.status.success(), String::from_utf8(run.stdout).unwrap())
        };
        let own_file = fixture("client.pem");
        let own_file = own_file.to_str().unwrap();
        let (ok, said) = ask("strict.test", own_file);
        let expected = format!("strict.test needs a certificate over QUIC 2 304 {}", own());
        assert_eq!((ok, said), (true, expected));
        let (ok, said) = ask("plain.test", own_file);
        let expected = "plain.test needs nothing over QUIC 0 304 0".to_owned();
        assert_eq!((ok, said), (true, expected));
        // TLS's own alerts: a certificate is required, the name is unknown.
        for (host, certificate, alert) in [
            ("strict.test", "-", "0x174"),
            ("other.test", own_file, "0x170"),
        ] {
            let (ok, said) = ask(host, certificate);
            assert!(!ok && said.contains(alert), "{host}: {said}");
        }
        server.stop();
    }

    /// Over QUIC beside TCP, from one server on a core, and a client that
    /// says nothing that can be read is forgotten soon.
    #[test]
    fn a_core_serves_http3_and_forgets_who_stays_silent() {
        let limit = ConnectionLimit::new(10);
        let seen = limit.clone();
        kinetio::Runtime::new().unwrap().block_on(async move {
            let socket = kinetio::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            let shutdown = kinetio_http::Shutdown::new();
            let mut config = Config::default();
            config.handshake_timeout = Duration::from_millis(300);
            let server = kinetio_http::CoreServer::new(Who, config)
                .with_shutdown(shutdown.clone())
                .limit_connections(&limit)
                .listen_h3(socket, hosts());
            let server = kinetio::spawn(server.serve());
            // An Initial packet with IDs of 8 bytes, and noise in it.
            let mut datagram = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 8];
            datagram.extend([9; 8]);
            datagram.extend([0, 0x44, 0xa0]);
            datagram.resize(1223, 7);
            let client = kinetio::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            client.send_to(datagram, addr).await.0.unwrap();
            let wait = async |open: usize| {
                let start = Instant::now();
                while seen.open() != open {
                    assert!(start.elapsed() < Duration::from_secs(10), "not {open}");
                    kinetio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            wait(1).await;
            wait(0).await;
            shutdown.shutdown();
            server.await.unwrap().unwrap();
        });
    }
}
