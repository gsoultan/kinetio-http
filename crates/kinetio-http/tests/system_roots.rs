//! The client with nothing said about trust: it goes by the operating
//! system. Run without `SSL_CERT_FILE`, which would replace the system's
//! roots.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;

use common::{fixture, TestServer};
use kinetio_http::client::{Client, ClientError};
use kinetio_http::routing::get;
use kinetio_http::tls::ServerConfig;
use kinetio_http::{Config, Request, Router};

/// A server with a certificate issued by the test authority, `ca.pem`.
fn start() -> TestServer {
    let chain = std::fs::read_to_string(fixture("chain.pem")).unwrap();
    let key = std::fs::read_to_string(fixture("pkcs8.pem")).unwrap();
    let tls = ServerConfig::from_pem(&chain, &key)
        .unwrap()
        .alpn(&[b"http/1.1"])
        .unwrap();
    TestServer::start_with(Config::default(), Arc::new(tls), || {
        Router::new().route("/", get(async |_: Request<'_>| "hello"))
    })
}

fn get_text(url: &str) -> Result<String, ClientError> {
    kinetio::Runtime::new().unwrap().block_on(async {
        let reply = Client::new().get(url).send().await?;
        Ok(reply.text().unwrap_or_default().to_owned())
    })
}

#[test]
fn refuses_an_unknown_authority() {
    if std::env::var_os("KINETIO_TEST_CA_INSTALLED").is_some() {
        eprintln!("skipped: the system trusts the test authority");
        return;
    }
    let server = start();
    let refused = get_text(&format!("https://localhost:{}/", server.addr.port()));
    assert!(matches!(refused, Err(ClientError::Tls(_))), "{refused:?}");
    server.stop();
}

/// As companies do with an authority of their own.
#[test]
fn trusts_an_authority_added_to_the_system() {
    if std::env::var_os("KINETIO_TEST_CA_INSTALLED").is_none() {
        eprintln!("skipped: ca.pem is not among the system's roots");
        return;
    }
    let server = start();
    let port = server.addr.port();
    for host in ["localhost", "127.0.0.1"] {
        let reply = get_text(&format!("https://{host}:{port}/"));
        assert_eq!(reply.unwrap(), "hello", "{host}");
    }
    server.stop();
}

#[test]
#[ignore = "needs the internet"]
fn trusts_a_public_site() {
    get_text("https://github.com/robots.txt").unwrap();
}
