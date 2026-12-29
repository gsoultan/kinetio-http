//! An authority the operating system trusts vouches only for the names in
//! its certificates. Needs `ca.pem` among the system's roots, and
//! `KINETIO_TEST_CA_INSTALLED` set to say so.

#![allow(clippy::unwrap_used, clippy::panic)]

use kinetio_http_tls::rustls::CertificateError;
use kinetio_http_tls::{ClientConfig, Connection, Error, ServerConfig};

/// Shake hands in memory with a server that has the certificate in
/// `chain.pem`, for `localhost` and `127.0.0.1`.
fn connect(host: &str) -> Result<(), Error> {
    let server = ServerConfig::from_pem(
        include_str!("fixtures/chain.pem"),
        include_str!("fixtures/pkcs8.pem"),
    );
    let mut server = Connection::server(&server.unwrap().alpn(&[b"http/1.1"]).unwrap()).unwrap();
    let mut client = Connection::client(&ClientConfig::system().unwrap(), host).unwrap();
    while client.is_handshaking() {
        let hello = std::mem::take(client.outgoing());
        server.read_tls(&hello).unwrap();
        let answer = std::mem::take(server.outgoing());
        assert!(!answer.is_empty(), "the handshake stalled");
        client.read_tls(&answer)?;
    }
    Ok(())
}

#[test]
fn checks_the_name_too() {
    if std::env::var_os("KINETIO_TEST_CA_INSTALLED").is_none() {
        eprintln!("skipped: ca.pem is not among the system's roots");
        return;
    }
    connect("localhost").unwrap();
    connect("127.0.0.1").unwrap();
    for host in ["example.com", "127.0.0.2"] {
        let refused = connect(host).unwrap_err();
        assert!(
            matches!(
                refused,
                Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                )
            ),
            "{host}: {refused}"
        );
    }
}
