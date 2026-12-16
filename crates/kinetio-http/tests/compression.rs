//! The compression layer end to end, with a hand-built client and curl.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::process::Command;

use common::TestServer;
use kinetio_http::compress::gunzip;
use kinetio_http::layer::Compression;
use kinetio_http::routing::get;
use kinetio_http::{Config, Request, Response, Router, Service, ServiceExt};

fn page() -> String {
    let mut page = String::from("<!doctype html><title>tachyon</title>\n");
    for n in 0..2000 {
        page.push_str(&format!("<li class=\"row\">item number {n}</li>\n"));
    }
    page
}

fn app() -> impl Service {
    Router::new()
        .route(
            "/page",
            get(async |_: Request<'_>| Response::text(page()).header("content-type", "text/html")),
        )
        .route("/small", get(async |_: Request<'_>| "tiny"))
        .route(
            "/image",
            get(async |_: Request<'_>| {
                Response::new(kinetio_http::StatusCode::OK)
                    .header("content-type", "image/png")
                    .body(vec![0u8; 50_000])
            }),
        )
        .route(
            "/already",
            get(async |_: Request<'_>| {
                Response::text(page())
                    .header("content-encoding", "br")
                    .header("vary", "cookie")
            }),
        )
        .layer(Compression::new())
}

fn request(path: &str, accept: Option<&str>) -> Vec<u8> {
    let accept = accept.map_or(String::new(), |a| format!("Accept-Encoding: {a}\r\n"));
    format!("GET {path} HTTP/1.1\r\nHost: x\r\n{accept}\r\n").into_bytes()
}

#[test]
fn compresses_what_is_worth_compressing() {
    let server = TestServer::start(Config::default(), app);
    let mut client = server.connect();
    let plain = page().into_bytes();

    let reply = client.request(&request("/page", Some("br, gzip")));
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("content-encoding"), Some("gzip"));
    assert_eq!(reply.header("vary"), Some("accept-encoding"));
    assert!(
        reply.body.len() < plain.len() / 5,
        "{} bytes",
        reply.body.len()
    );
    let mut unpacked = Vec::new();
    gunzip(&reply.body, &mut unpacked, plain.len()).unwrap();
    assert!(unpacked == plain);

    // A client that did not ask gets the page as it is, marked as
    // depending on the question.
    for accept in [None, Some("br"), Some("gzip;q=0")] {
        let reply = client.request(&request("/page", accept));
        assert_eq!(reply.header("content-encoding"), None);
        assert_eq!(reply.header("vary"), Some("accept-encoding"));
        assert!(reply.body == plain);
    }

    // Too small, not compressible, or encoded already: left alone.
    let reply = client.request(&request("/small", Some("gzip")));
    assert_eq!(
        (reply.header("content-encoding"), reply.text()),
        (None, "tiny")
    );
    assert_eq!(reply.header("vary"), None);
    let reply = client.request(&request("/image", Some("gzip")));
    assert_eq!(
        (reply.header("content-encoding"), reply.body.len()),
        (None, 50_000)
    );
    let reply = client.request(&request("/already", Some("gzip")));
    assert_eq!(reply.header("content-encoding"), Some("br"));
    assert_eq!(reply.header("vary"), Some("cookie"));
    assert!(reply.body == plain);
    server.stop();
}

#[test]
fn curl_decodes_it_over_http1_and_http2() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: curl is not installed");
        return;
    }
    let server = TestServer::start(Config::default(), app);
    let url = format!("http://{}/page", server.addr);
    for version in ["--http1.1", "--http2-prior-knowledge"] {
        let output = Command::new("curl")
            .args(["-sS", "--compressed", version, "-D", "-"])
            .arg(&url)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            head.to_ascii_lowercase().contains("content-encoding: gzip"),
            "{head}"
        );
        assert!(body == page(), "{version}");
    }
    server.stop();
}
