//! The HTTP/2 connection state machine, driven by a hand-built client.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use kinetio_http_codec::h2::frame::{
    self, flag, kind, ErrorCode, FrameHeader, DEFAULT_MAX_FRAME, PREFACE,
};
use kinetio_http_codec::h2::hpack::{Decoder, Encoder};
use kinetio_http_codec::h2::{Config, Connection, Event, RequestBuf};
use kinetio_http_core::{Method, Response, StatusCode};

#[derive(Debug)]
struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

impl Frame {
    fn code(&self) -> u32 {
        let at = self.payload.len() - 4;
        u32::from_be_bytes(self.payload[at..].try_into().unwrap())
    }
}

fn raw(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::write_header(&mut out, payload.len(), kind, flags, stream);
    out.extend_from_slice(payload);
    out
}

fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, v) in fields {
        Encoder::field(&mut out, n.as_bytes(), v.as_bytes(), false);
    }
    out
}

const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "http"),
    (":path", "/"),
    (":authority", "example.com"),
];

fn post(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut fields = vec![
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/upload"),
    ];
    fields.extend_from_slice(extra);
    fields
}

struct Peer {
    conn: Connection,
    decoder: Decoder,
    now: u64,
}

impl Peer {
    /// A connection past the handshake.
    fn new(config: Config) -> Peer {
        let mut peer = Peer {
            conn: Connection::new(config, 0),
            decoder: Decoder::new(4096),
            now: 0,
        };
        peer.send(PREFACE);
        peer.send(&raw(kind::SETTINGS, 0, 0, &[]));
        let frames = peer.frames();
        assert_eq!(frames[0].kind, kind::SETTINGS);
        assert_eq!(frames[0].flags, 0);
        assert_eq!(frames[1].kind, kind::WINDOW_UPDATE);
        assert_eq!(
            (frames[2].kind, frames[2].flags),
            (kind::SETTINGS, flag::ACK)
        );
        assert_eq!(frames.len(), 3);
        peer
    }

    fn send(&mut self, bytes: &[u8]) {
        assert_eq!(self.conn.receive(bytes, self.now), bytes.len());
    }

    fn headers(&mut self, stream: u32, fields: &[(&str, &str)], end_stream: bool) {
        let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
        self.send(&raw(kind::HEADERS, flags, stream, &block(fields)));
    }

    fn data(&mut self, stream: u32, data: &[u8], end_stream: bool) {
        let flags = if end_stream { flag::END_STREAM } else { 0 };
        self.send(&raw(kind::DATA, flags, stream, data));
    }

    fn reset(&mut self, stream: u32) {
        self.send(&raw(kind::RST_STREAM, 0, stream, &[0, 0, 0, 8]));
    }

    /// Leave the server room for `more` bytes.
    fn window(&mut self, stream: u32, more: u32) {
        let mut update = Vec::new();
        frame::write_window_update(&mut update, stream, more);
        self.send(&update);
    }

    fn frames(&mut self) -> Vec<Frame> {
        let mut out = Vec::new();
        self.conn.transmit(&mut out, self.now);
        let mut frames = Vec::new();
        let mut rest = &out[..];
        while let Some(h) = FrameHeader::parse(rest) {
            frames.push(Frame {
                kind: h.kind,
                flags: h.flags,
                stream: h.stream,
                payload: rest[9..9 + h.len].to_vec(),
            });
            rest = &rest[9 + h.len..];
        }
        assert!(rest.is_empty());
        frames
    }

    fn request(&mut self) -> RequestBuf {
        match self.conn.poll_event() {
            Some(Event::Request(req)) => req,
            other => panic!("expected a request, got {other:?}"),
        }
    }

    fn decode(&mut self, block: &[u8]) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        self.decoder
            .decode(block, |n, v| {
                fields.push((
                    String::from_utf8(n.to_vec()).unwrap(),
                    String::from_utf8(v.to_vec()).unwrap(),
                ));
                true
            })
            .unwrap();
        fields
    }

    /// Expect a GOAWAY with `code` as the last frame, and a finished
    /// connection.
    fn expect_goaway(&mut self, code: ErrorCode) {
        let frames = self.frames();
        let goaway = frames.last().expect("a frame");
        assert_eq!(goaway.kind, kind::GOAWAY, "{frames:?}");
        assert_eq!(goaway.code(), code as u32);
        assert!(self.conn.is_finished());
    }

    fn expect_rst(&mut self, stream: u32, code: ErrorCode) {
        let frames = self.frames();
        let rst = frames
            .iter()
            .find(|f| f.kind == kind::RST_STREAM)
            .unwrap_or_else(|| panic!("no RST_STREAM in {frames:?}"));
        assert_eq!((rst.stream, rst.code()), (stream, code as u32));
        assert!(!self.conn.is_finished());
    }
}

fn status_of(fields: &[(String, String)]) -> &str {
    assert_eq!(fields[0].0, ":status");
    &fields[0].1
}

#[test]
fn get_and_response() {
    let mut peer = Peer::new(Config::default());
    let mut fields = GET.to_vec();
    fields.extend([("user-agent", "test"), ("cookie", "a=1"), ("cookie", "b=2")]);
    peer.headers(1, &fields, true);
    let req = peer.request();
    assert_eq!(
        (req.stream(), req.method(), req.target()),
        (1, Method::Get, "/")
    );
    assert_eq!(req.headers().get_str("host"), Some("example.com"));
    assert_eq!(req.headers().get_str("User-Agent"), Some("test"));
    assert_eq!(req.headers().get_str("cookie"), Some("a=1; b=2"));
    assert_eq!(req.headers().len(), 3);
    assert!(req.body().is_empty());
    assert_eq!(peer.conn.active(), 1);

    let response = Response::text("hello")
        .header("X-Custom", "yes")
        .header("Connection", "close")
        .header("set-cookie", "id=1");
    peer.conn.respond(1, response, false, 0);
    peer.conn.recycle(req);
    let frames = peer.frames();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        (frames[0].kind, frames[0].flags, frames[0].stream),
        (kind::HEADERS, flag::END_HEADERS, 1)
    );
    let head = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&head), "200");
    let names: Vec<&str> = head.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            ":status",
            "date",
            "content-length",
            "content-type",
            "x-custom",
            "set-cookie"
        ]
    );
    assert_eq!(head[2].1, "5");
    assert_eq!(
        (frames[1].kind, frames[1].flags, frames[1].stream),
        (kind::DATA, flag::END_STREAM, 1)
    );
    assert_eq!(frames[1].payload, b"hello");
    assert_eq!(peer.conn.active(), 0);
    assert!(peer.conn.poll_event().is_none());
}

#[test]
fn post_with_padded_body_and_trailers() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &post(&[("content-length", "10")]), false);
    assert!(peer.conn.poll_event().is_none());
    peer.data(1, b"hello", false);
    // A padded frame: pad length 3.
    peer.send(&raw(kind::DATA, flag::PADDED, 1, b"\x03world\0\0\0"));
    let updates = peer.frames();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        (updates[0].kind, updates[0].stream, updates[0].code()),
        (kind::WINDOW_UPDATE, 1, 4)
    );
    // Trailers end the request.
    peer.headers(1, &[("x-checksum", "abc")], true);
    let req = peer.request();
    assert_eq!(req.method(), Method::Post);
    assert_eq!(req.target(), "/upload");
    assert_eq!(req.body(), b"helloworld");
    assert_eq!(req.headers().get_str("content-length"), Some("10"));
    peer.conn
        .respond(1, Response::new(StatusCode::NO_CONTENT), false, 0);
    let frames = peer.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].flags, flag::END_HEADERS | flag::END_STREAM);
    let head = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&head), "204");
    assert!(head.iter().all(|(n, _)| n != "content-length"));
}

#[test]
fn head_requests_get_no_body() {
    let mut peer = Peer::new(Config::default());
    peer.headers(
        1,
        &[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":path", "/x?y=1"),
        ],
        true,
    );
    let req = peer.request();
    assert_eq!((req.method(), req.target()), (Method::Head, "/x?y=1"));
    peer.conn.respond(1, Response::text("hello"), true, 0);
    let frames = peer.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].flags, flag::END_HEADERS | flag::END_STREAM);
    let head = peer.decode(&frames[0].payload);
    assert!(head.contains(&("content-length".to_owned(), "5".to_owned())));
}

#[test]
fn content_length_must_match() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &post(&[("content-length", "10")]), false);
    peer.data(1, b"short", true);
    peer.expect_rst(1, ErrorCode::Protocol);
    peer.headers(3, &post(&[("content-length", "2")]), false);
    peer.data(3, b"long", false);
    peer.expect_rst(3, ErrorCode::Protocol);
    peer.headers(5, &post(&[("content-length", "2")]), true);
    peer.expect_rst(5, ErrorCode::Protocol);
    peer.headers(
        7,
        &post(&[("content-length", "2"), ("content-length", "3")]),
        false,
    );
    peer.expect_rst(7, ErrorCode::Protocol);
    assert!(peer.conn.poll_event().is_none());
    assert_eq!(peer.conn.active(), 0);
}

#[test]
fn malformed_requests_reset_the_stream_only() {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![(":method", "GET"), (":scheme", "http")],
        vec![(":method", "GET"), (":path", "/")],
        vec![(":scheme", "http"), (":path", "/")],
        vec![(":method", "GET"), (":scheme", "http"), (":path", "")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "no-slash"),
        ],
        vec![(":method", "GET"), (":scheme", "http"), (":path", "/a b")],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":path", "/"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":status", "200"),
        ],
        vec![
            (":method", "GET"),
            (":scheme", "http"),
            ("a", "b"),
            (":path", "/"),
        ],
        [&GET[..], &[("Upper", "x")]].concat(),
        [&GET[..], &[("connection", "keep-alive")]].concat(),
        [&GET[..], &[("transfer-encoding", "chunked")]].concat(),
        [&GET[..], &[("te", "gzip")]].concat(),
        [&GET[..], &[("x", " padded")]].concat(),
        [&GET[..], &[("x", "line\nbreak")]].concat(),
        [&GET[..], &[("bad name", "x")]].concat(),
        [&GET[..], &[("content-length", "1x")]].concat(),
    ];
    let mut peer = Peer::new(Config::default());
    let mut id = 1;
    for fields in &cases {
        peer.headers(id, fields, true);
        let frames = peer.frames();
        assert_eq!(frames.len(), 1, "{fields:?}");
        assert_eq!(
            (frames[0].kind, frames[0].stream, frames[0].code()),
            (kind::RST_STREAM, id, 1),
            "{fields:?}"
        );
        id += 2;
    }
    assert!(peer.conn.poll_event().is_none());
    // The connection, and its HPACK state, are intact.
    peer.headers(id, &[&GET[..], &[("te", "trailers")]].concat(), true);
    assert_eq!(peer.request().stream(), id);
}

#[test]
fn refused_methods() {
    let mut peer = Peer::new(Config::default());
    peer.headers(
        1,
        &[(":method", "BREW"), (":scheme", "http"), (":path", "/")],
        true,
    );
    peer.headers(
        3,
        &[(":method", "CONNECT"), (":authority", "example.com:443")],
        false,
    );
    let frames = peer.frames();
    let first = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&first), "501");
    assert_eq!(frames[0].flags, flag::END_HEADERS | flag::END_STREAM);
    let second = peer.decode(&frames[1].payload);
    assert_eq!(status_of(&second), "501");
    // The second request was still open, so it is reset after the answer.
    assert_eq!(
        (frames[2].kind, frames[2].stream, frames[2].code()),
        (kind::RST_STREAM, 3, 0)
    );
    assert_eq!(frames.len(), 3);
    assert_eq!(peer.conn.active(), 0);
    // Late frames for the reset stream are ignored.
    peer.data(3, b"tunnel", true);
    assert!(peer.frames().is_empty());
}

#[test]
fn limits_on_headers_and_bodies() {
    let config = Config {
        max_header_list: 200,
        max_body: 8,
        ..Config::default()
    };
    let mut peer = Peer::new(config);

    let big = "v".repeat(300);
    peer.headers(1, &[&GET[..], &[("x-big", big.as_str())]].concat(), true);
    let frames = peer.frames();
    let fields = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&fields), "431");

    peer.headers(3, &post(&[("content-length", "9")]), false);
    let frames = peer.frames();
    let fields = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&fields), "413");
    assert_eq!((frames[1].kind, frames[1].code()), (kind::RST_STREAM, 0));

    peer.headers(5, &post(&[]), false);
    peer.data(5, b"12345", false);
    assert!(peer.frames().is_empty());
    peer.data(5, b"6789", false);
    let frames = peer.frames();
    let fields = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&fields), "413");
    assert_eq!(
        (frames[1].kind, frames[1].stream, frames[1].code()),
        (kind::RST_STREAM, 5, 0)
    );

    peer.headers(7, &post(&[]), false);
    peer.data(7, b"12345678", true);
    assert_eq!(peer.request().body(), b"12345678");
    assert_eq!(peer.conn.active(), 1);
}

#[test]
fn concurrency_limit_refuses_streams() {
    let config = Config {
        max_concurrent_streams: 2,
        ..Config::default()
    };
    let mut peer = Peer::new(config);
    peer.headers(1, &GET, true);
    peer.headers(3, &GET, true);
    peer.headers(5, &GET, true);
    peer.expect_rst(5, ErrorCode::RefusedStream);
    let (a, b) = (peer.request(), peer.request());
    assert!(peer.conn.poll_event().is_none());
    peer.conn
        .respond(a.stream(), Response::new(StatusCode::OK), false, 0);
    peer.frames();
    peer.headers(7, &GET, true);
    assert_eq!(peer.request().stream(), 7);
    assert_eq!(b.stream(), 3);
}

#[test]
fn headers_split_across_continuation_frames() {
    let mut peer = Peer::new(Config::default());
    let fields = [&GET[..], &[("x-one", "1"), ("x-two", "2")]].concat();
    let block = block(&fields);
    let (a, rest) = block.split_at(3);
    let (b, c) = rest.split_at(5);
    let mut bytes = raw(kind::HEADERS, flag::END_STREAM, 1, a);
    bytes.extend(raw(kind::CONTINUATION, 0, 1, b));
    bytes.extend(raw(kind::CONTINUATION, 0, 1, &[]));
    bytes.extend(raw(kind::CONTINUATION, flag::END_HEADERS, 1, c));
    // Fed one byte at a time, to exercise partial frames.
    let mut pending = Vec::new();
    for byte in bytes {
        pending.push(byte);
        let used = peer.conn.receive(&pending, 0);
        pending.drain(..used);
    }
    assert!(pending.is_empty());
    let req = peer.request();
    assert_eq!(req.headers().get_str("x-two"), Some("2"));
}

#[test]
fn large_response_headers_use_continuation() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &GET, true);
    let _req = peer.request();
    let mut response = Response::new(StatusCode::OK);
    for i in 0..40u32 {
        // Hard to compress, so the block exceeds one frame.
        let value: String = (0..1000u32)
            .map(|j| char::from(b'!' + ((i * 31 + j * 7) % 90) as u8))
            .collect();
        response = response.header(format!("x-header-{i}"), value);
    }
    peer.conn.respond(1, response, false, 0);
    let frames = peer.frames();
    assert!(frames.len() >= 3, "{}", frames.len());
    assert_eq!(
        (frames[0].kind, frames[0].flags),
        (kind::HEADERS, flag::END_STREAM)
    );
    let last = frames.len() - 1;
    let mut block = Vec::new();
    for (i, f) in frames.iter().enumerate() {
        assert!(f.payload.len() <= DEFAULT_MAX_FRAME);
        if i > 0 {
            assert_eq!(f.kind, kind::CONTINUATION);
            assert_eq!(f.flags, if i == last { flag::END_HEADERS } else { 0 });
        }
        block.extend_from_slice(&f.payload);
    }
    assert_eq!(peer.decode(&block).len(), 43);
}

#[test]
fn response_bodies_obey_flow_control() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &GET, true);
    let _req = peer.request();
    let body: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
    peer.conn.respond(
        1,
        Response::new(StatusCode::OK).body(body.clone()),
        false,
        0,
    );
    assert_eq!(peer.conn.deadline(), None);

    let frames = peer.frames();
    let mut got = Vec::new();
    for f in &frames[1..] {
        assert_eq!((f.kind, f.flags), (kind::DATA, 0));
        assert!(f.payload.len() <= DEFAULT_MAX_FRAME);
        got.extend_from_slice(&f.payload);
    }
    // Both default windows are 65,535 bytes.
    assert_eq!(got.len(), 65_535);
    // Nothing more can go, which starts the stall clock.
    peer.now = 1000;
    assert!(peer.frames().is_empty());
    assert_eq!(peer.conn.deadline(), Some(31_000));

    // Opening only the stream window is not enough.
    let mut update = Vec::new();
    frame::write_window_update(&mut update, 1, 1 << 20);
    peer.send(&update);
    assert!(peer.frames().is_empty());
    update.clear();
    frame::write_window_update(&mut update, 0, 20_000);
    peer.send(&update);
    for f in peer.frames() {
        got.extend_from_slice(&f.payload);
    }
    assert_eq!(got.len(), 85_535);
    assert_eq!(peer.conn.deadline(), None);
    update.clear();
    frame::write_window_update(&mut update, 0, 1 << 20);
    peer.send(&update);
    let frames = peer.frames();
    assert_eq!(frames.last().unwrap().flags, flag::END_STREAM);
    for f in frames {
        got.extend_from_slice(&f.payload);
    }
    assert_eq!(got, body);
    assert_eq!(peer.conn.active(), 0);

    // When the peer leaves no room for anybody's response for longer than
    // the request timeout, the connection closes.
    peer.headers(3, &GET, true);
    let _req = peer.request();
    peer.conn.respond(
        3,
        Response::new(StatusCode::OK).body(vec![0u8; 2 << 20]),
        false,
        peer.now,
    );
    peer.window(3, 4 << 20);
    while !peer.frames().is_empty() {}
    peer.now = 5000;
    assert!(peer.frames().is_empty());
    assert_eq!(peer.conn.deadline(), Some(31_000));
    peer.conn.handle_timeout(30_999);
    assert!(!peer.conn.is_finished());
    peer.conn.handle_timeout(31_000);
    peer.expect_goaway(ErrorCode::NoError);
}

#[test]
fn a_reader_that_stops_loses_its_own_response_only() {
    let mut peer = Peer::new(Config::default());
    peer.window(0, 1 << 30);
    // Two responses, larger than the 65,535 bytes a stream has room for.
    peer.headers(1, &GET, true);
    let _req = peer.request();
    let body = Response::new(StatusCode::OK).body(vec![1u8; 100_000]);
    peer.conn.respond(1, body, false, 0);
    let _req = peer.open_stream(3, true);
    assert!(matches!(peer.conn.poll_event(), Some(Event::End(3))));
    let headers = kinetio_http_core::HeaderList::new();
    peer.conn.send_head(3, StatusCode::OK, &headers, false, 0);
    assert!(peer.conn.send_data(3, &mut vec![3u8; 100_000]));
    while !peer.frames().is_empty() {}
    assert_eq!(peer.conn.deadline(), Some(30_000));

    // One of them goes on being read,
    peer.now = 20_000;
    peer.window(3, 10_000);
    assert_eq!(peer.frames().len(), 1);
    assert!(peer.frames().is_empty());
    // so only the other is given up. All of it had been handed over, so
    // there is nobody to tell.
    peer.now = 30_000;
    peer.conn.handle_timeout(30_000);
    peer.expect_rst(1, ErrorCode::Cancel);
    assert!(peer.conn.poll_event().is_none());
    assert_eq!(peer.conn.active(), 1);
    assert_eq!(peer.conn.deadline(), Some(50_000));

    // Room that came in time counts, even if nothing was sent since.
    peer.window(3, 1);
    peer.conn.handle_timeout(50_000);
    peer.now = 50_000;
    assert_eq!(peer.frames().len(), 1);
    assert!(peer.frames().is_empty());
    assert_eq!(peer.conn.deadline(), Some(80_000));

    // The application is still at work on the second, so it is told.
    peer.conn.handle_timeout(80_000);
    peer.expect_rst(3, ErrorCode::Cancel);
    assert!(matches!(peer.conn.poll_event(), Some(Event::Reset(3))));
    peer.headers(5, &GET, true);
    assert_eq!(peer.request().stream(), 5);
}

#[test]
fn responses_take_turns() {
    let mut peer = Peer::new(Config::default());
    let mut settings = Vec::new();
    frame::write_settings(&mut settings, &[(4, 1 << 30)]);
    peer.send(&settings);
    peer.window(0, 1 << 30);
    peer.frames();
    // Four large responses fill a whole `transmit` between them,
    let large = [1, 3, 5, 7];
    for stream in large {
        peer.headers(stream, &GET, true);
        let _req = peer.request();
        let body = Response::new(StatusCode::OK).body(vec![0u8; 4 << 20]);
        peer.conn.respond(stream, body, false, 0);
    }
    peer.frames();
    // and still a small one that comes later gets its turn.
    peer.headers(9, &GET, true);
    let _req = peer.request();
    peer.conn.respond(9, Response::text("small"), false, 0);
    let mut frames = peer.frames();
    frames.extend(peer.frames());
    assert!(frames
        .iter()
        .any(|f| (f.stream, f.kind, &f.payload[..]) == (9, kind::DATA, b"small")));
    // The large ones advance together.
    let mut sent = [0usize; 4];
    for _ in 0..30 {
        for f in peer.frames() {
            sent[large.iter().position(|&s| s == f.stream).unwrap()] += f.payload.len();
        }
    }
    let (least, most) = (sent.iter().min().unwrap(), sent.iter().max().unwrap());
    assert!(*least > 0 && most - least <= DEFAULT_MAX_FRAME, "{sent:?}");
}

#[test]
fn settings_change_windows_and_frame_size() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &GET, true);
    let _req = peer.request();
    peer.conn.respond(
        1,
        Response::new(StatusCode::OK).body(vec![7u8; 50_000]),
        false,
        0,
    );
    // Shrink the stream window to 10 bytes, after the stream exists.
    let mut settings = Vec::new();
    frame::write_settings(&mut settings, &[(4, 10), (5, 32_768)]);
    peer.send(&settings);
    let frames = peer.frames();
    let data: Vec<&Frame> = frames.iter().filter(|f| f.kind == kind::DATA).collect();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].payload.len(), 10);
    // Growing it again releases the rest, in the larger frames now allowed.
    settings.clear();
    frame::write_settings(&mut settings, &[(4, 60_000)]);
    peer.send(&settings);
    let frames = peer.frames();
    let data: Vec<usize> = frames
        .iter()
        .filter(|f| f.kind == kind::DATA)
        .map(|f| f.payload.len())
        .collect();
    assert_eq!(data, [32_768, 17_222]);
}

#[test]
fn connection_errors() {
    let get = block(&GET);
    let headers = |stream, flags| raw(kind::HEADERS, flags, stream, &get);
    let oversized = {
        let mut f = Vec::new();
        frame::write_header(&mut f, 16_385, kind::DATA, 0, 1);
        f
    };
    use ErrorCode::{Compression, FlowControl, FrameSize, Protocol, StreamClosed};
    let cases: Vec<(&str, Vec<u8>, ErrorCode)> = vec![
        ("data on stream 0", raw(kind::DATA, 0, 0, b"x"), Protocol),
        ("data on idle stream", raw(kind::DATA, 0, 1, b"x"), Protocol),
        ("headers on stream 0", headers(0, 4), Protocol),
        ("even stream id", headers(2, 4), Protocol),
        ("oversized frame", oversized, FrameSize),
        (
            "lone continuation",
            raw(kind::CONTINUATION, 4, 1, &[]),
            Protocol,
        ),
        (
            "frame inside a header block",
            [headers(1, 0), raw(kind::PING, 0, 0, &[0; 8])].concat(),
            Protocol,
        ),
        (
            "continuation on another stream",
            [headers(1, 0), raw(kind::CONTINUATION, 4, 3, &[])].concat(),
            Protocol,
        ),
        (
            "reused stream id",
            [headers(3, 5), headers(1, 5)].concat(),
            StreamClosed,
        ),
        (
            "zero window increment",
            raw(kind::WINDOW_UPDATE, 0, 0, &[0; 4]),
            Protocol,
        ),
        (
            "window overflow",
            raw(kind::WINDOW_UPDATE, 0, 0, &[0x7f, 0xff, 0xff, 0xff]),
            FlowControl,
        ),
        (
            "short window update",
            raw(kind::WINDOW_UPDATE, 0, 0, &[0; 3]),
            FrameSize,
        ),
        (
            "window update on idle stream",
            raw(kind::WINDOW_UPDATE, 0, 9, &[0, 0, 0, 1]),
            Protocol,
        ),
        (
            "settings length",
            raw(kind::SETTINGS, 0, 0, &[0; 5]),
            FrameSize,
        ),
        (
            "settings ack with payload",
            raw(kind::SETTINGS, 1, 0, &[0; 6]),
            FrameSize,
        ),
        (
            "settings on a stream",
            raw(kind::SETTINGS, 0, 1, &[]),
            Protocol,
        ),
        (
            "enable_push 2",
            raw(kind::SETTINGS, 0, 0, &[0, 2, 0, 0, 0, 2]),
            Protocol,
        ),
        (
            "huge initial window",
            raw(kind::SETTINGS, 0, 0, &[0, 4, 0x80, 0, 0, 0]),
            FlowControl,
        ),
        (
            "tiny max frame",
            raw(kind::SETTINGS, 0, 0, &[0, 5, 0, 0, 0, 1]),
            Protocol,
        ),
        ("ping length", raw(kind::PING, 0, 0, &[0; 7]), FrameSize),
        ("ping on a stream", raw(kind::PING, 0, 1, &[0; 8]), Protocol),
        (
            "push promise",
            raw(kind::PUSH_PROMISE, 4, 1, &[0; 4]),
            Protocol,
        ),
        (
            "rst on idle stream",
            raw(kind::RST_STREAM, 0, 1, &[0; 4]),
            Protocol,
        ),
        (
            "rst length",
            [headers(1, 5), raw(kind::RST_STREAM, 0, 1, &[0; 3])].concat(),
            FrameSize,
        ),
        (
            "priority on stream 0",
            raw(kind::PRIORITY, 0, 0, &[0; 5]),
            Protocol,
        ),
        (
            "padding longer than frame",
            raw(kind::HEADERS, 4 | 8, 1, &[200, 0x82]),
            Protocol,
        ),
        (
            "bad hpack index",
            raw(kind::HEADERS, 5, 1, &[0xff, 0x7f]),
            Compression,
        ),
        (
            "truncated hpack",
            raw(kind::HEADERS, 5, 1, &[0x40, 0x05, b'a']),
            Compression,
        ),
        ("goaway length", raw(kind::GOAWAY, 0, 0, &[0; 7]), FrameSize),
    ];
    for (name, bytes, code) in cases {
        let mut peer = Peer::new(Config::default());
        peer.send(&bytes);
        let frames = peer.frames();
        let goaway = frames.last().unwrap_or_else(|| panic!("{name}: no frames"));
        assert_eq!(
            (goaway.kind, goaway.code()),
            (kind::GOAWAY, code as u32),
            "{name}"
        );
        assert!(peer.conn.is_finished(), "{name}");
        // Everything after a fatal error is swallowed.
        peer.send(b"garbage");
        assert!(peer.frames().is_empty(), "{name}");
    }
}

#[test]
fn bad_starts() {
    let mut conn = Connection::new(Config::default(), 0);
    assert_eq!(conn.receive(b"PRI * HTTP/2.0\r\n", 0), 0);
    assert!(!conn.is_finished());
    assert_eq!(conn.receive(b"PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n", 0), 24);
    assert!(conn.is_finished());

    let mut conn = Connection::new(Config::default(), 0);
    conn.receive(b"GET / HTTP/1.1\r\n", 0);
    assert!(conn.is_finished());

    // The first frame must be SETTINGS, and not an acknowledgement.
    for first in [
        raw(kind::PING, 0, 0, &[0; 8]),
        raw(kind::SETTINGS, 1, 0, &[]),
    ] {
        let mut conn = Connection::new(Config::default(), 0);
        conn.receive(&[&PREFACE[..], &first].concat(), 0);
        assert!(conn.is_finished());
    }
}

#[test]
fn tolerated_frames() {
    let mut peer = Peer::new(Config::default());
    peer.send(&raw(0xbb, 0xff, 1, b"unknown extension frame"));
    peer.send(&raw(kind::PRIORITY, 0, 9, &[0, 0, 0, 0, 16]));
    peer.send(&raw(kind::SETTINGS, flag::ACK, 0, &[]));
    assert!(peer.frames().is_empty());
    peer.send(&raw(kind::PING, 0, 0, b"12345678"));
    peer.send(&raw(kind::PING, flag::ACK, 0, b"12345678"));
    let frames = peer.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(
        (frames[0].kind, frames[0].flags, &frames[0].payload[..]),
        (kind::PING, flag::ACK, &b"12345678"[..])
    );
    // HEADERS with padding and a priority block.
    let mut payload = vec![2, 0, 0, 0, 0, 16];
    payload.extend(block(&GET));
    payload.extend([0, 0]);
    let flags = flag::END_HEADERS | flag::END_STREAM | flag::PADDED | flag::PRIORITY;
    peer.send(&raw(kind::HEADERS, flags, 1, &payload));
    assert_eq!(peer.request().target(), "/");
    assert!(!peer.conn.is_finished());
}

#[test]
fn peer_reset_cancels_the_request() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &GET, true);
    let req = peer.request();
    peer.send(&raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert!(matches!(peer.conn.poll_event(), Some(Event::Reset(1))));
    assert_eq!(peer.conn.active(), 0);
    // A response that comes anyway goes nowhere.
    peer.conn.respond(1, Response::text("late"), false, 0);
    peer.conn.recycle(req);
    assert!(peer.frames().is_empty());
    // A second reset of the same, now closed, stream is ignored.
    peer.send(&raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert!(peer.frames().is_empty());
}

/// Start 100 requests and reset each, which uses up what may start at once.
/// Returns the next stream to open.
fn rapid_resets(peer: &mut Peer) -> u32 {
    for id in (1..200).step_by(2) {
        peer.headers(id, &GET, true);
        assert_eq!(peer.request().stream(), id);
        peer.reset(id);
        assert!(matches!(peer.conn.poll_event(), Some(Event::Reset(n)) if n == id));
    }
    201
}

#[test]
fn rapid_resets_only_make_requests_wait() {
    let mut peer = Peer::new(Config::default());
    let mut id = rapid_resets(&mut peer);
    // From here on requests wait, and one that is reset before its turn
    // never starts.
    for _ in 0..1000 {
        peer.headers(id, &GET, true);
        peer.reset(id);
        id += 2;
    }
    assert!(!peer.conn.has_events());
    assert_eq!(peer.conn.active(), 0);
    // The connection may belong to a proxy with other visitors, so it goes
    // on, with as many starts a second as it may have streams open.
    let (a, b, c) = (id, id + 2, id + 4);
    for stream in [a, b, c] {
        peer.headers(stream, &GET, true);
    }
    assert_eq!(peer.conn.deadline(), Some(10));
    peer.conn.handle_timeout(9);
    assert!(!peer.conn.has_events());
    peer.conn.handle_timeout(10);
    assert_eq!(peer.request().stream(), a);
    assert!(!peer.conn.has_events());
    // An answer lets two more start.
    peer.conn.respond(a, Response::text("a"), false, 10);
    assert!(peer.conn.has_events());
    assert_eq!(peer.request().stream(), b);
    assert_eq!(peer.request().stream(), c);
    // Nobody waits any more, so there is nothing to wake up for.
    assert_eq!(peer.conn.deadline(), None);
    assert!(peer.frames().iter().all(|f| f.stream == a));
    assert!(!peer.conn.is_finished());
}

#[test]
fn whoever_waits_for_answers_never_waits_for_a_start() {
    let mut peer = Peer::new(Config::default());
    let mut id = 1;
    // Over and over as many as may be open, in no time at all.
    for _ in 0..50 {
        let round: Vec<u32> = (0..100).map(|i| id + 2 * i).collect();
        id += 200;
        for &stream in &round {
            peer.headers(stream, &GET, true);
            assert_eq!(peer.request().stream(), stream);
        }
        for stream in round {
            peer.conn.respond(stream, Response::text("ok"), false, 0);
        }
        while !peer.frames().is_empty() {}
        peer.window(0, 200);
    }
}

#[test]
fn a_streamed_request_that_waited_is_whole() {
    let mut peer = Peer::new(Config::default());
    let id = rapid_resets(&mut peer);
    let path = [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", "/stream"),
    ];
    for stream in [id, id + 2] {
        let flags = flag::END_HEADERS;
        peer.send_streamed(&raw(kind::HEADERS, flags, stream, &block(&path)));
        peer.data(stream, b"one", false);
        peer.data(stream, b"two", false);
    }
    peer.data(id + 2, b"three", true);
    assert!(!peer.conn.has_events());

    peer.conn.handle_timeout(20);
    let mut body = Vec::new();
    assert!(matches!(peer.conn.poll_event(), Some(Event::Open(req)) if req.stream() == id));
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(n)) if n == id));
    peer.conn.read(id, &mut body);
    assert_eq!(body, b"onetwo");
    let id = id + 2;
    assert!(matches!(peer.conn.poll_event(), Some(Event::Open(req)) if req.stream() == id));
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(n)) if n == id));
    assert!(matches!(peer.conn.poll_event(), Some(Event::End(n)) if n == id));
    body.clear();
    peer.conn.read(id, &mut body);
    assert_eq!(body, b"onetwothree");
    // More of the first arrives as usual.
    peer.data(id - 2, b"!", true);
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(n)) if n == id - 2));
    assert!(matches!(peer.conn.poll_event(), Some(Event::End(n)) if n == id - 2));
}

#[test]
fn frames_that_crossed_an_early_answer_are_ignored() {
    let config = Config {
        max_body: 8,
        ..Config::default()
    };
    let mut peer = Peer::new(config);
    let streams = (1..200).step_by(2);
    // As many as may be open are refused before their requests have ended,
    for stream in streams.clone() {
        peer.headers(stream, &post(&[("content-length", "9")]), false);
    }
    let resets = peer.frames();
    let resets = resets.iter().filter(|f| f.kind == kind::RST_STREAM);
    assert_eq!(resets.count(), 100);
    // while the rest of them is under way.
    for stream in streams {
        peer.data(stream, b"123456789", false);
        peer.headers(stream, &[("x-checksum", "abc")], true);
    }
    assert!(peer.frames().is_empty());
    assert!(!peer.conn.is_finished());
    peer.headers(201, &GET, true);
    assert_eq!(peer.request().stream(), 201);
}

#[test]
fn control_frame_floods_are_cut_off() {
    let mut peer = Peer::new(Config::default());
    let ping = raw(kind::PING, 0, 0, &[0; 8]);
    // Read regularly, any number of pings is fine.
    let mut out = Vec::new();
    for _ in 0..20_000 {
        peer.send(&ping);
        assert!(!peer.conn.is_finished(), "closed while being read");
        out.clear();
        peer.conn.transmit(&mut out, 0);
    }
    // Never read, the acknowledgements pile up and the peer is dropped.
    for _ in 0..10_000 {
        peer.send(&ping);
    }
    peer.expect_goaway(ErrorCode::EnhanceYourCalm);

    let mut peer = Peer::new(Config::default());
    peer.send(&raw(kind::HEADERS, 0, 1, &[]));
    for _ in 0..8 {
        peer.send(&raw(kind::CONTINUATION, 0, 1, &[]));
    }
    assert!(!peer.conn.is_finished());
    peer.send(&raw(kind::CONTINUATION, 0, 1, &[]));
    peer.expect_goaway(ErrorCode::EnhanceYourCalm);

    // A header block that never ends is capped.
    let mut peer = Peer::new(Config::default());
    peer.send(&raw(kind::HEADERS, 0, 1, &[0; 1000]));
    for _ in 0..16 {
        peer.send(&raw(kind::CONTINUATION, 0, 1, &[0; 1000]));
    }
    peer.expect_goaway(ErrorCode::EnhanceYourCalm);
}

#[test]
fn flow_control_violations() {
    // Stream window: 100,000 bytes.
    let config = Config {
        max_body: 100_000,
        ..Config::default()
    };
    let mut peer = Peer::new(config);
    peer.headers(1, &post(&[]), false);
    for _ in 0..6 {
        peer.data(1, &[0; 16_384], false);
    }
    assert!(peer.frames().is_empty());
    // 114,688 bytes: past the stream window.
    peer.data(1, &[0; 16_384], false);
    peer.expect_rst(1, ErrorCode::FlowControl);

    // The connection window is 1 MiB, replenished as data arrives.
    let config = Config {
        max_body: 4 << 20,
        ..Config::default()
    };
    let mut peer = Peer::new(config);
    peer.headers(1, &post(&[]), false);
    let mut updates = 0;
    for _ in 0..200 {
        peer.data(1, &[0; 16_384], false);
        updates += peer
            .frames()
            .iter()
            .filter(|f| f.kind == kind::WINDOW_UPDATE && f.stream == 0)
            .count();
    }
    assert!(!peer.conn.is_finished());
    assert_eq!(updates, 6);
    peer.data(1, b"", true);
    assert_eq!(peer.request().body().len(), 200 * 16_384);
}

#[test]
fn graceful_shutdown() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &GET, true);
    let _req = peer.request();
    peer.conn.go_away();
    peer.conn.go_away();
    let frames = peer.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, kind::GOAWAY);
    assert_eq!(&frames[0].payload, &[0, 0, 0, 1, 0, 0, 0, 0]);
    assert!(!peer.conn.is_finished());
    // Requests that crossed the GOAWAY are dropped without a fuss, and
    // HPACK stays in sync through them.
    peer.headers(3, &GET, false);
    peer.data(3, b"x", true);
    assert!(peer.conn.poll_event().is_none());
    assert!(peer.frames().is_empty());
    peer.conn.respond(1, Response::text("bye"), false, 0);
    assert_eq!(peer.frames().len(), 2);
    assert!(peer.conn.is_finished());

    // A GOAWAY from the peer has the same effect.
    let mut peer = Peer::new(Config::default());
    peer.send(&raw(kind::GOAWAY, 0, 0, &[0; 8]));
    assert!(peer.conn.is_finished());
}

#[test]
fn timeouts() {
    let config = Config::default();
    let mut peer = Peer::new(config);
    assert_eq!(peer.conn.deadline(), Some(75_000));
    peer.now = 10_000;
    peer.headers(1, &post(&[]), false);
    assert_eq!(peer.conn.deadline(), Some(40_000));
    peer.now = 20_000;
    peer.headers(3, &GET, true);
    let _req = peer.request();
    peer.conn.handle_timeout(39_999);
    assert!(peer.frames().is_empty());
    peer.conn.handle_timeout(40_000);
    let frames = peer.frames();
    let fields = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&fields), "408");
    assert_eq!((frames[1].kind, frames[1].stream), (kind::RST_STREAM, 1));
    // A request being handled has no deadline here.
    assert_eq!(peer.conn.deadline(), None);
    peer.now = 50_000;
    peer.conn
        .respond(3, Response::new(StatusCode::OK), false, 50_000);
    peer.frames();
    assert_eq!(peer.conn.deadline(), Some(125_000));
    peer.conn.handle_timeout(125_000);
    peer.expect_goaway(ErrorCode::NoError);
    assert_eq!(peer.conn.deadline(), None);

    // A header block left hanging.
    let mut peer = Peer::new(config);
    peer.now = 5;
    peer.send(&raw(kind::HEADERS, 0, 1, &[]));
    assert_eq!(peer.conn.deadline(), Some(30_005));
    peer.conn.handle_timeout(30_005);
    peer.expect_goaway(ErrorCode::EnhanceYourCalm);
}

#[test]
fn expect_continue() {
    let mut peer = Peer::new(Config::default());
    peer.headers(1, &post(&[("expect", "100-continue")]), false);
    let frames = peer.frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].flags, flag::END_HEADERS);
    let fields = peer.decode(&frames[0].payload);
    assert_eq!(fields, [(":status".to_owned(), "100".to_owned())]);
    peer.data(1, b"body", true);
    assert_eq!(peer.request().body(), b"body");
}

#[test]
fn many_streams_interleave_and_buffers_are_reused() {
    let mut peer = Peer::new(Config::default());
    let mut id = 1;
    for round in 0..50 {
        let ids = [id, id + 2, id + 4];
        id += 6;
        for stream in ids {
            peer.headers(stream, &post(&[]), false);
        }
        for chunk in 0..3 {
            for stream in ids {
                peer.data(stream, format!("{stream}-{chunk};").as_bytes(), chunk == 2);
            }
        }
        for _ in ids {
            let req = peer.request();
            let stream = req.stream();
            assert_eq!(
                req.body(),
                format!("{stream}-0;{stream}-1;{stream}-2;").as_bytes()
            );
            peer.conn
                .respond(stream, Response::text(format!("r{round}")), false, 0);
            peer.conn.recycle(req);
        }
        let frames = peer.frames();
        assert_eq!(frames.len(), 6);
        assert_eq!(peer.conn.active(), 0);
    }
}

// ----- streamed requests and responses ----------------------------------

fn streamed(req: &RequestBuf) -> bool {
    req.target().starts_with("/stream")
}

impl Peer {
    fn send_streamed(&mut self, bytes: &[u8]) {
        assert_eq!(
            self.conn.receive_with(bytes, self.now, &mut streamed),
            bytes.len()
        );
    }

    fn open_stream(&mut self, stream: u32, end_stream: bool) -> RequestBuf {
        let fields = [
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/stream/echo"),
            ("content-type", "application/grpc"),
        ];
        let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
        self.send_streamed(&raw(kind::HEADERS, flags, stream, &block(&fields)));
        // Body events of earlier streams may still be queued.
        loop {
            match self.conn.poll_event() {
                Some(Event::Open(req)) => return req,
                Some(Event::Data(_) | Event::End(_)) => {}
                other => panic!("expected an open stream, got {other:?}"),
            }
        }
    }
}

#[test]
fn streamed_exchange_with_trailers() {
    let mut peer = Peer::new(Config::default());
    let req = peer.open_stream(1, false);
    assert_eq!(req.target(), "/stream/echo");
    assert_eq!(
        req.headers().get_str("content-type"),
        Some("application/grpc")
    );
    // Other requests on the connection are still collected whole.
    peer.headers(3, &GET, true);
    assert_eq!(peer.request().stream(), 3);

    peer.data(1, b"one", false);
    peer.data(1, b"two", false);
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(1))));
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(1))));
    let mut body = Vec::new();
    peer.conn.read(1, &mut body);
    assert_eq!(body, b"onetwo");
    peer.conn.read(1, &mut body);
    assert_eq!(body, b"onetwo");

    // The response starts while the request is still open.
    let mut headers = kinetio_http_core::HeaderList::new();
    headers.insert("content-type", "application/grpc").unwrap();
    peer.conn.send_head(1, StatusCode::OK, &headers, false, 0);
    let mut chunk = b"first".to_vec();
    assert!(peer.conn.send_data(1, &mut chunk));
    assert!(chunk.is_empty());
    assert_eq!(peer.conn.buffered(1), Some(5));
    let frames = peer.frames();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        (frames[0].kind, frames[0].flags),
        (kind::HEADERS, flag::END_HEADERS)
    );
    let head = peer.decode(&frames[0].payload);
    assert_eq!(status_of(&head), "200");
    assert!(head.iter().all(|(n, _)| n != "content-length"));
    assert_eq!((frames[1].kind, frames[1].flags), (kind::DATA, 0));
    assert_eq!(frames[1].payload, b"first");
    assert_eq!(peer.conn.buffered(1), Some(0));

    peer.data(1, b"three", true);
    assert!(matches!(peer.conn.poll_event(), Some(Event::Data(1))));
    assert!(matches!(peer.conn.poll_event(), Some(Event::End(1))));

    // Data queued before the trailers goes out before them.
    let mut chunk = b"second".to_vec();
    assert!(peer.conn.send_data(1, &mut chunk));
    let mut trailers = kinetio_http_core::HeaderList::new();
    trailers.insert("grpc-status", "0").unwrap();
    peer.conn.finish(1, Some(trailers), 0);
    assert!(!peer.conn.send_data(1, &mut b"late".to_vec()));
    let frames = peer.frames();
    assert_eq!(frames.len(), 2);
    assert_eq!((frames[0].kind, frames[0].flags), (kind::DATA, 0));
    assert_eq!(frames[0].payload, b"second");
    assert_eq!(
        (frames[1].kind, frames[1].flags),
        (kind::HEADERS, flag::END_HEADERS | flag::END_STREAM)
    );
    let fields = peer.decode(&frames[1].payload);
    assert_eq!(fields, [("grpc-status".to_owned(), "0".to_owned())]);
    assert_eq!(peer.conn.active(), 1);
    assert_eq!(peer.conn.buffered(1), None);
    peer.conn.recycle(req);
}

#[test]
fn streamed_response_endings() {
    let mut peer = Peer::new(Config::default());
    let headers = kinetio_http_core::HeaderList::new();

    // Finished with nothing queued: an empty DATA frame ends the stream.
    let _req = peer.open_stream(1, true);
    assert!(matches!(peer.conn.poll_event(), Some(Event::End(1))));
    peer.conn.send_head(1, StatusCode::OK, &headers, false, 0);
    peer.conn.finish(1, None, 0);
    let frames = peer.frames();
    assert_eq!(
        (frames[1].kind, frames[1].flags),
        (kind::DATA, flag::END_STREAM)
    );
    assert!(frames[1].payload.is_empty());

    // Finished with data queued: the last DATA frame ends it.
    let _req = peer.open_stream(3, true);
    peer.conn.send_head(3, StatusCode::OK, &headers, false, 0);
    peer.conn.send_data(3, &mut b"bye".to_vec());
    peer.conn.finish(3, None, 0);
    let frames = peer.frames();
    assert_eq!(
        (frames[1].kind, frames[1].flags),
        (kind::DATA, flag::END_STREAM)
    );
    assert_eq!(frames[1].payload, b"bye");

    // A head that is the whole response ("trailers-only" in gRPC), sent
    // while the request is still open, resets the rest of the request.
    let _req = peer.open_stream(5, false);
    let mut only = kinetio_http_core::HeaderList::new();
    only.insert("grpc-status", "12").unwrap();
    peer.conn.send_head(5, StatusCode::OK, &only, true, 0);
    let frames = peer.frames();
    assert_eq!(frames[0].flags, flag::END_HEADERS | flag::END_STREAM);
    assert_eq!((frames[1].kind, frames[1].code()), (kind::RST_STREAM, 0));

    // Abandoned by the application.
    let _req = peer.open_stream(7, false);
    peer.conn.cancel(7, ErrorCode::Internal);
    peer.expect_rst(7, ErrorCode::Internal);
    assert!(peer.conn.poll_event().is_none());
    assert_eq!(peer.conn.active(), 0);
}

#[test]
fn streamed_requests_have_no_size_limit_but_obey_flow_control() {
    let config = Config {
        max_body: 100_000,
        ..Config::default()
    };
    let mut peer = Peer::new(config);
    let _req = peer.open_stream(1, false);
    let mut body = Vec::new();
    let mut updates = 0;
    // 1.6 MB through a 100,000 byte window, released as it is consumed.
    for _ in 0..100 {
        peer.data(1, &[7; 16_384], false);
        peer.conn.read(1, &mut body);
        peer.conn.release(1, 16_384);
        updates += peer
            .frames()
            .iter()
            .filter(|f| f.kind == kind::WINDOW_UPDATE && f.stream == 1)
            .count();
    }
    assert_eq!(body.len(), 1_638_400);
    assert!((25..=33).contains(&updates), "{updates}");
    // A streamed request is not timed: it may stay open as long as it likes.
    assert_eq!(peer.conn.deadline(), None);

    // Consumed by nobody, the window runs out and the peer is at fault
    // for sending past it.
    let _req = peer.open_stream(3, false);
    for _ in 0..6 {
        peer.data(3, &[7; 16_384], false);
    }
    assert!(peer.frames().is_empty());
    peer.data(3, &[7; 16_384], false);
    peer.expect_rst(3, ErrorCode::FlowControl);
}

#[test]
fn streamed_request_reset_by_peer() {
    let mut peer = Peer::new(Config::default());
    let _req = peer.open_stream(1, false);
    peer.conn.send_head(
        1,
        StatusCode::OK,
        &kinetio_http_core::HeaderList::new(),
        false,
        0,
    );
    peer.frames();
    // Unlike a collected request, the application is still at work after
    // the head is sent, so it is told.
    peer.send(&raw(kind::RST_STREAM, 0, 1, &[0, 0, 0, 8]));
    assert!(matches!(peer.conn.poll_event(), Some(Event::Reset(1))));
    assert!(!peer.conn.send_data(1, &mut b"x".to_vec()));
    assert_eq!(peer.conn.buffered(1), None);
}
