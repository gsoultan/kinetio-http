//! The WebSocket client against this crate's own server, with the
//! server's socket shared so that it sends and receives at once.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::rc::Rc;
use std::time::Duration;

use common::TestServer;
use kinetio::future::join;
use kinetio_http::client::{WebSocketClient, WsConnectError, WsMessage};
use kinetio_http::routing::stream;
use kinetio_http::stream::{BodyReader, ResponseWriter};
use kinetio_http::ws::{self, Message};
use kinetio_http::{Config, HeaderList, Method, Request, Router, StatusCode};

const LIMIT: Duration = Duration::from_secs(10);

/// Answers each message with its length while it sends a count of its
/// own, both at once; "big N" asks for N bytes back.
async fn talk(req: Request<'_>, body: BodyReader, response: ResponseWriter) {
    if req.header("authorization") != Some("Bearer yes") {
        let mut response = response;
        let mut headers = HeaderList::new();
        let _ = headers.insert("content-type", "text/plain");
        response.send_head(StatusCode::UNAUTHORIZED, headers);
        let _ = response.write(b"who are you?").await;
        response.finish(None);
        return;
    }
    let Some(socket) = ws::accept_with_protocols(&req, body, response, &["link"]) else {
        return;
    };
    let socket = Rc::new(socket.into_shared());
    socket.set_max_message(64 << 20);
    let counting = async {
        for i in 0..50u32 {
            socket.send_binary(&i.to_be_bytes()).await.unwrap();
            socket.ping(b"still there").await.unwrap();
        }
    };
    let answering = async {
        while let Ok(Some(message)) = socket.recv().await {
            let answer = match message {
                Message::Text(text) if text.starts_with("big ") => {
                    vec![7u8; text[4..].parse().unwrap()]
                }
                Message::Text(text) if text == "bye" => {
                    socket.close(4001, "as asked").await;
                    continue;
                }
                Message::Text(text) => (text.len() as u64).to_be_bytes().to_vec(),
                Message::Binary(data) => (data.len() as u64).to_be_bytes().to_vec(),
            };
            socket.send_binary(&answer).await.unwrap();
        }
    };
    join(counting, answering).await;
}

fn app() -> Router {
    Router::new().route("/talk", stream(Method::Get, talk))
}

fn authorized() -> HeaderList {
    let mut headers = HeaderList::new();
    headers.insert("authorization", "Bearer yes").unwrap();
    headers.insert("sec-websocket-protocol", "link").unwrap();
    headers
}

/// Sends and receives at once against `url`.
async fn exchange(url: String, tls: Option<kinetio_http::tls::ClientConfig>) {
    let socket = WebSocketClient::connect(&url, tls, &authorized(), LIMIT)
        .await
        .unwrap();
    assert_eq!(socket.protocol(), Some("link"));
    socket.set_max_message(64 << 20);
    let big = vec![3u8; 5 << 20];
    let sending = async {
        socket.send_binary(&big).await.unwrap();
        socket
            .send(&WsMessage::Text("big 3000000".into()))
            .await
            .unwrap();
        socket.send_binary(&[]).await.unwrap();
    };
    let receiving = async {
        let mut counted = 0u32;
        let mut answers = Vec::new();
        while answers.len() < 3 || counted < 50 {
            match socket.recv().await.unwrap().unwrap() {
                WsMessage::Binary(data) if data.len() == 4 => {
                    assert_eq!(data, counted.to_be_bytes());
                    counted += 1;
                }
                WsMessage::Binary(data) => answers.push(data),
                WsMessage::Text(text) => panic!("{text}"),
            }
        }
        answers
    };
    let ((), answers) = join(sending, receiving).await;
    assert_eq!(answers[0], (5u64 << 20).to_be_bytes());
    assert_eq!(answers[1], vec![7u8; 3_000_000]);
    assert_eq!(answers[2], 0u64.to_be_bytes());

    socket.send(&WsMessage::Text("bye".into())).await.unwrap();
    assert_eq!(socket.recv().await.unwrap(), None);
    assert_eq!(socket.close_reason(), Some((Some(4001), "as asked".into())));
}

#[test]
fn sends_and_receives_at_once() {
    let server = TestServer::start(Config::default(), app);
    let url = format!("http://{}/talk", server.addr);
    kinetio::Runtime::new()
        .unwrap()
        .block_on(exchange(url, None));
    server.stop();
}

#[cfg(feature = "tls")]
#[test]
fn over_tls() {
    let chain = std::fs::read_to_string(common::fixture("chain.pem")).unwrap();
    let key = std::fs::read_to_string(common::fixture("pkcs8.pem")).unwrap();
    // A server that would speak HTTP/2 if asked: the client asks for
    // HTTP/1.1 alone.
    let tls = kinetio_http::tls::ServerConfig::from_pem(&chain, &key)
        .unwrap()
        .alpn(&[b"h2", b"http/1.1"])
        .unwrap();
    let server = TestServer::start_with(Config::default(), std::sync::Arc::new(tls), app);
    let url = format!("https://localhost:{}/talk", server.addr.port());
    let roots = std::fs::read_to_string(common::fixture("ca.pem")).unwrap();
    let tls = kinetio_http::tls::ClientConfig::with_roots_pem(&roots).unwrap();
    kinetio::Runtime::new()
        .unwrap()
        .block_on(exchange(url, Some(tls)));
    server.stop();
}

#[test]
fn a_refusal_says_what_the_server_answered() {
    let server = TestServer::start(Config::default(), app);
    let url = format!("http://{}/talk", server.addr);
    kinetio::Runtime::new().unwrap().block_on(async {
        let refused = WebSocketClient::connect(&url, None, &HeaderList::new(), LIMIT).await;
        match refused {
            Err(WsConnectError::Refused(status, headers, body)) => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(headers.get("content-type"), Some("text/plain"));
                assert_eq!(body, b"who are you?");
            }
            other => panic!("{other:?}"),
        }
        let missing = format!("http://{}/nowhere", server.addr);
        let refused = WebSocketClient::connect(&missing, None, &authorized(), LIMIT).await;
        assert!(
            matches!(
                refused,
                Err(WsConnectError::Refused(StatusCode::NOT_FOUND, _, _))
            ),
            "{refused:?}"
        );
    });
    server.stop();
}

#[test]
fn a_receive_cut_short_loses_nothing() {
    let server = TestServer::start(Config::default(), app);
    let url = format!("http://{}/talk", server.addr);
    kinetio::Runtime::new().unwrap().block_on(async {
        let socket = WebSocketClient::connect(&url, None, &authorized(), LIMIT)
            .await
            .unwrap();
        socket.set_max_message(64 << 20);
        let opened = socket.last_heard();
        socket
            .send(&WsMessage::Text("big 20000000".into()))
            .await
            .unwrap();
        // Give up on receives again and again while the big one arrives.
        let mut counted = 0u32;
        let mut big = None;
        while big.is_none() || counted < 50 {
            match kinetio::time::timeout(Duration::from_micros(200), socket.recv()).await {
                Err(_) => continue,
                Ok(message) => match message.unwrap().unwrap() {
                    WsMessage::Binary(data) if data.len() == 4 => {
                        assert_eq!(data, counted.to_be_bytes());
                        counted += 1;
                    }
                    WsMessage::Binary(data) => big = Some(data),
                    WsMessage::Text(text) => panic!("{text}"),
                },
            }
        }
        assert_eq!(big.unwrap(), vec![7u8; 20_000_000]);
        assert!(socket.last_heard() > opened);
    });
    server.stop();
}
