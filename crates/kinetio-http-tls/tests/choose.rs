//! Settings chosen from what the client says first, and what is known of a
//! connection afterwards. Both ends are in memory.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;
use std::sync::Arc;

use kinetio_http_tls::rustls::pki_types::pem::PemObject;
use kinetio_http_tls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use kinetio_http_tls::rustls::server::WebPkiClientVerifier;
use kinetio_http_tls::rustls::{self, RootCertStore};
use kinetio_http_tls::{Choice, ClientConfig, Connection, Error, Hello, ServerConfig};

fn read(name: &str) -> String {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::read_to_string(folder.join(name)).unwrap()
}

fn chain(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(read(name).as_bytes())
        .map(Result::unwrap)
        .collect()
}

fn key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(read("pkcs8.pem").as_bytes()).unwrap()
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for ca in CertificateDer::pem_slice_iter(read("client-ca.pem").as_bytes()) {
        roots.add(ca.unwrap()).unwrap();
    }
    roots
}

fn plain() -> ServerConfig {
    ServerConfig::from_pem(&read("chain.pem"), &read("pkcs8.pem")).unwrap()
}

/// TLS 1.3 alone, and only for a client with a certificate.
fn strict() -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots()), provider.clone()).build();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier.unwrap())
        .with_single_cert(chain("chain.pem"), key())
        .unwrap();
    ServerConfig::from_rustls(config)
}

/// A client that does not check whom it talks to, so that it can ask for
/// any name.
fn client(name: &str, has_certificate: bool) -> Connection {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Anyone));
    let config = if has_certificate {
        builder
            .with_client_auth_cert(chain("client.pem"), key())
            .unwrap()
    } else {
        builder.with_no_client_auth()
    };
    Connection::client(&ClientConfig::from_rustls(config), name).unwrap()
}

#[derive(Debug)]
struct Anyone;

impl rustls::client::danger::ServerCertVerifier for Anyone {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// `strict.test` asks more of its clients than `plain.test`, and there is
/// no other host.
fn server() -> Connection {
    let (strict, other) = (strict(), plain());
    let config = plain().choose_with(move |hello| match hello.server_name()? {
        "strict.test" => Some(Choice::new(&strict).mark(Arc::new("strict"))),
        "plain.test" => Some(Choice::new(&other).mark(Arc::new(hello.cipher_suites().count()))),
        _ => None,
    });
    Connection::server(&config).unwrap()
}

/// Pass what either end has to say to the other until both are silent.
/// Returns how each of them ended.
fn talk(
    client: &mut Connection,
    server: &mut Connection,
    step: usize,
) -> (Result<(), Error>, Result<(), Error>) {
    let (mut here, mut there) = (Ok(()), Ok(()));
    loop {
        let up = std::mem::take(client.outgoing());
        let down = std::mem::take(server.outgoing());
        if up.is_empty() && down.is_empty() {
            return (here, there);
        }
        for piece in up.chunks(step) {
            there = there.and_then(|()| server.read_tls(piece));
        }
        for piece in down.chunks(step) {
            here = here.and_then(|()| client.read_tls(piece));
        }
    }
}

#[test]
fn each_host_has_its_own_settings() {
    for step in [1, 7, usize::MAX] {
        let (mut client, mut server) = (client("Plain.test", true), server());
        assert!(server.is_handshaking() && server.info().is_none());
        assert_eq!(talk(&mut client, &mut server, step), (Ok(()), Ok(())));
        let info = server.info().unwrap();
        assert_eq!(info.server_name.as_deref(), Some("plain.test"));
        // It has one, and was not asked for it.
        assert!(info.certificates.is_empty());
        assert!(*info.mark::<usize>().unwrap() > 3);
        assert!(client.write(b"hello"));
        talk(&mut client, &mut server, step).1.unwrap();
        assert_eq!(server.plaintext(), b"hello");
    }
}

#[test]
fn a_host_can_ask_for_a_certificate() {
    let (mut with, mut server_of_with) = (client("strict.test", true), server());
    talk(&mut with, &mut server_of_with, usize::MAX).1.unwrap();
    let info = server_of_with.info().unwrap();
    let sent: Vec<Vec<u8>> = chain("client.pem").iter().map(|c| c.to_vec()).collect();
    assert_eq!(info.certificates, sent);
    assert_eq!(info.version, 0x0304);
    assert_ne!(info.cipher_suite, 0);
    assert_eq!(info.mark::<&str>(), Some(&"strict"));
    assert!(info.mark::<usize>().is_none());

    let (mut without, mut server) = (client("strict.test", false), server());
    let (_, there) = talk(&mut without, &mut server, usize::MAX);
    assert_eq!(there, Err(Error::NoCertificatesPresented));
    assert!(server.info().is_none());
}

#[test]
fn a_host_that_is_not_there_is_refused() {
    let (mut client, mut server) = (client("other.test", true), server());
    let (here, there) = talk(&mut client, &mut server, usize::MAX);
    let told = Error::AlertReceived(rustls::AlertDescription::UnrecognisedName);
    assert_eq!(here, Err(told));
    assert!(there.is_err() && server.info().is_none());
    assert!(!server.write(b"x"));
}

/// A hello may be spread over records, and come with what follows it.
#[test]
fn a_hello_in_pieces_is_put_together() {
    for size in [1, 40, 300] {
        let (mut client, mut server) = (client("plain.test", false), server());
        let hello = client.outgoing().split_off(5);
        client.outgoing().clear();
        let mut records = Vec::new();
        for piece in hello.chunks(size) {
            records.extend([22, 3, 1, 0, 0]);
            let at = records.len() - 2;
            records[at..].copy_from_slice(&(piece.len() as u16).to_be_bytes());
            records.extend(piece);
        }
        // What a client sends for old proxies' sake.
        records.extend([20, 3, 3, 0, 1, 1]);
        server.read_tls(&records).unwrap();
        assert_eq!(talk(&mut client, &mut server, usize::MAX), (Ok(()), Ok(())));
        assert!(server.info().is_some());
    }
}

#[test]
fn what_is_no_hello_is_refused_at_once() {
    let endless = [&[22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff][..]].concat();
    for bytes in [
        &b"GET / HTTP/1.1\r\n"[..],
        b"GET",
        &[22, 3, 1, 0, 0],
        &endless,
    ] {
        let mut server = server();
        assert!(server.read_tls(bytes).is_err(), "{bytes:?}");
        // An alert: fatal, and that it cannot be decoded.
        assert_eq!(server.outgoing(), &[21, 3, 3, 0, 2, 2, 50]);
        assert!(server.read_tls(bytes).is_err());
    }
}

/// Whatever a client does to its hello: if rustls takes it, the settings
/// were chosen for the name that rustls sees.
#[test]
fn both_readers_see_the_same_name() {
    let hello = std::mem::take(client("plain.test", false).outgoing());
    let (mut taken, mut named) = (0, 0);
    for at in 5..hello.len() {
        for change in [1, 2, 0x20, 0x80, 0xff] {
            let mut hello = hello.clone();
            hello[at] ^= change;
            let mut rustls = rustls::server::Acceptor::default();
            rustls.read_tls(&mut hello.as_slice()).unwrap();
            let ours = Hello::parse(&hello[5..], false);
            let Ok(Some(accepted)) = rustls.accept() else {
                continue;
            };
            taken += 1;
            let Ok(Some(ours)) = ours else {
                // Turned away for what rustls would put up with.
                continue;
            };
            named += 1;
            let theirs = accepted.client_hello();
            let name = theirs.server_name().map(str::to_lowercase);
            assert_eq!(ours.server_name(), name.as_deref(), "{at} {change}");
            let suites = theirs.cipher_suites().iter().map(|&suite| suite.into());
            assert!(ours.cipher_suites().eq(suites), "{at} {change}");
        }
    }
    assert!(taken > 1000 && named > taken * 9 / 10, "{named} of {taken}");
}
