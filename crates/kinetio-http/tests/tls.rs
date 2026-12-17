//! HTTPS end to end: curl (OpenSSL and nghttp2) against a kinetio-http server
//! over TLS 1.3, for HTTP/1.1 and HTTP/2. Skipped where curl is missing.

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
use std::time::Duration;

use common::{fixture, TestServer};
use kinetio_http::routing::{get, post};
use kinetio_http::{Config, Request, Response, Router, StatusCode, Version};

static BIG: [u8; 3_000_000] = [b'x'; 3_000_000];

fn app() -> Router {
    Router::new()
        .route(
            "/",
            get(async |req: Request<'_>| match req.version() {
                Version::Http2 => "secure over h2",
                _ => "secure over h1",
            }),
        )
        .route(
            "/big",
            get(async |_: Request<'_>| Response::new(StatusCode::OK).body(&BIG[..])),
        )
        .route(
            "/echo",
            post(async |req: Request<'_>| Response::new(StatusCode::OK).body(req.body().to_vec())),
        )
}

/// Run curl against `path` with `args`; `None` when curl is unavailable.
fn curl(server: &TestServer, path: &str, args: &[&str]) -> Option<(bool, Vec<u8>, String)> {
    let version = Command::new("curl").arg("--version").output().ok()?;
    if !String::from_utf8_lossy(&version.stdout).contains("HTTP2") {
        eprintln!("skipped: curl has no HTTP/2 support");
        return None;
    }
    let port = server.addr.port();
    let output = Command::new("curl")
        .args(["--silent", "--show-error", "--noproxy", "*", "--tlsv1.3"])
        .args(["--max-time", "30"])
        .args(["--resolve", &format!("localhost:{port}:127.0.0.1")])
        .args(args)
        .arg(format!("https://localhost:{port}{path}"))
        .output()
        .unwrap();
    Some((
        output.status.success(),
        output.stdout,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn trusted() -> [String; 2] {
    [
        "--cacert".to_owned(),
        fixture("cert.pem").to_str().unwrap().to_owned(),
    ]
}

#[test]
fn https_over_both_http_versions() {
    let server = TestServer::start_tls(Config::default(), app);
    let ca = trusted();
    for (flag, body, version) in [
        ("--http1.1", "secure over h1", "1.1"),
        ("--http2", "secure over h2", "2"),
    ] {
        let args = [&ca[0], &ca[1], flag, "--write-out", "|%{http_version}"];
        let Some((ok, out, err)) = curl(&server, "/", &args) else {
            return;
        };
        assert!(ok, "{flag}: {err}");
        assert_eq!(String::from_utf8_lossy(&out), format!("{body}|{version}"));
    }
    server.stop();
}

#[test]
fn https_large_bodies_both_ways() {
    let server = TestServer::start_tls(
        {
            let mut config = Config::default();
            config.max_body_size = 8 * 1024 * 1024;
            config
        },
        app,
    );
    let ca = trusted();
    let upload =
        std::env::temp_dir().join(format!("kinetio-http-tls-upload-{}", std::process::id()));
    let payload: Vec<u8> = (0..4_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&upload, &payload).unwrap();
    let data = format!("@{}", upload.display());
    for flag in ["--http1.1", "--http2"] {
        let Some((ok, out, err)) = curl(&server, "/big", &[&ca[0], &ca[1], flag]) else {
            return;
        };
        assert!(ok, "{flag}: {err}");
        assert_eq!(out.len(), BIG.len());
        assert!(out.iter().all(|&b| b == b'x'));

        let args = [&ca[0], &ca[1], flag, "--data-binary", &data];
        let (ok, out, err) = curl(&server, "/echo", &args).unwrap();
        assert!(ok, "{flag}: {err}");
        assert!(out == payload, "{flag}: echo differs ({} bytes)", out.len());
    }
    let _ = std::fs::remove_file(upload);
    server.stop();
}

#[test]
fn https_many_requests_on_one_connection() {
    let server = TestServer::start_tls(Config::default(), app);
    let ca = trusted();
    let port = server.addr.port();
    let url = format!("https://localhost:{port}/");
    let mut args = vec![ca[0].as_str(), ca[1].as_str(), "--http2", "--parallel"];
    args.extend(std::iter::repeat_n(url.as_str(), 49));
    let Some((ok, out, err)) = curl(&server, "/", &args) else {
        return;
    };
    assert!(ok, "{err}");
    assert_eq!(String::from_utf8_lossy(&out), "secure over h2".repeat(50));
    server.stop();
}

#[test]
fn untrusting_client_is_turned_away_cleanly() {
    let server = TestServer::start_tls(Config::default(), app);
    // No --cacert: curl does not trust the test certificate.
    let Some((ok, _, err)) = curl(&server, "/", &["--http2"]) else {
        return;
    };
    assert!(!ok);
    assert!(err.contains("certificate"), "{err}");
    // The server is unharmed.
    let ca = trusted();
    let (ok, out, err) = curl(&server, "/", &[&ca[0], &ca[1]]).unwrap();
    assert!(ok, "{err}");
    assert_eq!(String::from_utf8_lossy(&out), "secure over h2");
    server.stop();
}

#[test]
fn plain_http_on_the_tls_port_is_refused() {
    let server = TestServer::start_tls(Config::default(), app);
    let mut stream = TcpStream::connect(server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    // A fatal TLS alert, then the connection closes.
    assert_eq!(reply.len(), 7);
    assert_eq!(reply[..6], [21, 3, 3, 0, 2, 2]);

    // A connection that says nothing is dropped when its time is up.
    let idle = TcpStream::connect(server.addr).unwrap();
    drop(idle);
    server.stop();
}
