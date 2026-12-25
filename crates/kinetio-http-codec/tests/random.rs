//! Random and damaged input: whatever a peer sends, the protocol code must
//! return, without panicking and without growing.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use kinetio_http_codec::h1::{
    decode_chunked, find_head_end, parse_head, parse_response_head, ChunkDecoder, ChunkedBody,
    Limits, Url, MAX_HEADERS,
};
use kinetio_http_codec::h2::frame::{self, kind, ErrorCode, PREFACE};
use kinetio_http_codec::h2::hpack::{Decoder, Encoder, IndexingEncoder};
use kinetio_http_codec::h2::{
    ClientConfig, ClientConnection, ClientEvent, Config, Connection, Event, RequestHead,
};
use kinetio_http_codec::ws;
use kinetio_http_core::{HeaderIndex, HeaderList, Headers, Response, StatusCode};

/// A small xorshift generator: the same inputs every run, so that a failure
/// can be repeated. `KINETIO_RANDOM_ROUNDS` multiplies the work.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 16
    }

    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n.max(1)
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1))
            .map(|_| self.next() as u8)
            .collect()
    }

    /// Change `data` in a few places: flip, insert, remove, repeat, cut.
    fn damage(&mut self, data: &mut Vec<u8>) {
        for _ in 0..self.below(4) {
            let at = self.below(data.len().max(1));
            match self.below(6) {
                0 | 1 if at < data.len() => data[at] = self.next() as u8,
                2 if at < data.len() => data[at] ^= 1 << self.below(8),
                3 => data.insert(at.min(data.len()), self.next() as u8),
                4 if at < data.len() => {
                    let end = (at + 1 + self.below(8)).min(data.len());
                    let piece = data[at..end].to_vec();
                    if self.below(2) == 0 {
                        data.drain(at..end);
                    } else {
                        data.splice(at..at, piece);
                    }
                }
                _ => {
                    if self.below(4) == 0 {
                        data.truncate(at);
                    }
                }
            }
        }
    }
}

fn rounds(n: usize) -> usize {
    let times = std::env::var("KINETIO_RANDOM_ROUNDS").ok();
    n * times.and_then(|t| t.parse().ok()).unwrap_or(1)
}

const HEADS: [&[u8]; 7] = [
    b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /a/b?c=d%20e HTTP/1.1\r\nHost: example.com:80\r\nAccept: */*\r\nCookie: a=b; c=d\r\n\r\n",
    b"POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 12\r\nExpect: 100-continue\r\n\r\n",
    b"POST /up HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\nconnection: keep-alive, x\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost:\t a \t\r\nX-Empty:\r\nConnection: close\r\n\r\n",
    b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n",
    b"HEAD / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
];

#[test]
fn request_heads() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let limits = Limits {
        max_head: 512,
        max_body: 1000,
    };
    let mut accepted = 0;
    for _ in 0..rounds(60_000) {
        let mut input = random.pick(&HEADS).to_vec();
        random.damage(&mut input);
        let mut index = [HeaderIndex::default(); MAX_HEADERS];
        if let Ok(Some(head)) = parse_head(&input, &mut index, &limits) {
            accepted += 1;
            if !input.starts_with(b"\r\n") {
                assert_eq!(find_head_end(&input, 0), Some(head.head_len - 4));
            }
            let target = &input[head.target.0..head.target.1];
            assert!(target.iter().all(|b| (0x21..0x7f).contains(b)));
            let headers = Headers::new(&input[..head.head_len], &index[..head.header_count]);
            for header in headers.iter() {
                assert!(!header.name.is_empty());
                assert!(!header.value.contains(&b'\r') && !header.value.contains(&b'\n'));
            }
            // Every shorter input is incomplete, never an error, so a
            // head is read the same however it is split up.
            let cut = random.below(head.head_len);
            let short = parse_head(&input[..cut], &mut index, &limits);
            assert!(matches!(short, Ok(None)), "{short:?} at {cut}");
        }
    }
    assert!(accepted > 1000);
}

#[test]
fn response_heads_and_urls() {
    let mut random = Random(0x1234_5678_9abc_def1);
    let heads: [&[u8]; 3] = [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nDate: x\r\n\r\n",
        b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        b"HTTP/1.0 204\r\n\r\n",
    ];
    let urls: [&[u8]; 4] = [
        b"http://example.com/a?b",
        b"https://[::1]:8443/",
        b"http://h:1",
        b"https://user@host/%20",
    ];
    for _ in 0..rounds(40_000) {
        let mut input = random.pick(&heads).to_vec();
        random.damage(&mut input);
        let mut seen = 0;
        let _ = parse_response_head(&input, 4096, false, |name, value| {
            seen += name.len() + value.len();
        });
        assert!(seen <= input.len());
        let mut url = random.pick(&urls).to_vec();
        random.damage(&mut url);
        if let Ok(url) = std::str::from_utf8(&url) {
            if let Some(url) = Url::parse(url) {
                let _ = url.authority();
            }
        }
    }
}

#[test]
fn chunked_bodies() {
    let mut random = Random(0x0123_4567_89ab_cdef);
    let mut accepted = 0;
    for _ in 0..rounds(30_000) {
        let mut input = Vec::new();
        for _ in 0..random.below(5) {
            let data = random.bytes(40);
            if !data.is_empty() {
                let extension = random.pick(&["", ";a=b", " "]);
                input.extend_from_slice(format!("{:x}{extension}\r\n", data.len()).as_bytes());
                input.extend_from_slice(&data);
                input.extend_from_slice(b"\r\n");
            }
        }
        input.extend_from_slice(random.pick(&[&b"0\r\n\r\n"[..], b"0\r\nx-t: 1\r\n\r\n"]));
        random.damage(&mut input);
        input.extend(random.bytes(3));

        let mut whole = input.clone();
        let expected = decode_chunked(&mut whole, 100);

        // The same bytes, arriving in pieces.
        let mut body = ChunkedBody::default();
        let mut buf = Vec::new();
        let mut left = &input[..];
        let result = loop {
            let (piece, rest) = left.split_at(random.below(left.len().min(20) + 1));
            buf.extend_from_slice(piece);
            left = rest;
            match body.decode(&mut buf, 100) {
                Ok(None) if !left.is_empty() => {}
                result => break result,
            }
        };
        if let Ok(Some(done)) = &result {
            accepted += 1;
            assert!(done.consumed <= input.len() && done.body_len <= 100);
        }
        if let (Ok(Some(a)), Ok(Some(b))) = (&result, &expected) {
            assert_eq!((a.body_len, a.consumed), (b.body_len, b.consumed));
            assert_eq!(buf[..a.body_len], whole[..b.body_len]);
        } else {
            assert_eq!(result.is_err(), expected.is_err(), "{input:?}");
        }

        let mut decoder = ChunkDecoder::new();
        let mut out = Vec::new();
        for piece in input.chunks(1 + random.below(20)) {
            if decoder.decode(piece, &mut out, usize::MAX).is_err() || decoder.is_done() {
                break;
            }
        }
        assert!(out.len() <= input.len());
    }
    assert!(accepted > 1000);
}

#[test]
fn websocket_frames() {
    let mut random = Random(0xdead_beef_cafe_f00d);
    for _ in 0..rounds(40_000) {
        let mut input = Vec::new();
        ws::encode_frame(&mut input, ws::Opcode::Text, true, &random.bytes(200));
        random.damage(&mut input);
        if let Ok(Some(header)) = ws::parse_header(&input) {
            let _ = format!("{header:?}");
        }
        let payload = random.bytes(10);
        let _ = ws::parse_close(&payload);
        let mut masked = payload.clone();
        let mask = [1, 2, 3, random.next() as u8];
        ws::unmask(&mut masked, mask);
        ws::unmask(&mut masked, mask);
        assert_eq!(masked, payload);
        let mut key = Vec::new();
        ws::base64_encode(&mut key, &random.bytes(20));
        random.damage(&mut key);
        if let Ok(key) = std::str::from_utf8(&key) {
            let _ = ws::is_valid_key(key);
        }
    }
}

fn raw(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    frame::write_header(out, payload.len(), kind, flags, stream);
    out.extend_from_slice(payload);
}

fn block(random: &mut Random, response: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let fields: &[(&str, &str)] = if response {
        &[
            (":status", "200"),
            ("content-type", "text/plain"),
            ("x-a", "b"),
        ]
    } else {
        &[
            (":method", "POST"),
            (":scheme", "http"),
            (":path", "/x"),
            (":authority", "a"),
            ("content-length", "5"),
            ("cookie", "a=b"),
            ("te", "trailers"),
        ]
    };
    let mut indexing = IndexingEncoder::new();
    let indexed = random.below(2) == 0;
    for (name, value) in fields {
        if random.below(12) == 0 {
            continue;
        }
        if indexed {
            indexing.field(&mut out, name.as_bytes(), value.as_bytes(), false, false);
        } else {
            Encoder::field(&mut out, name.as_bytes(), value.as_bytes(), false);
        }
    }
    if random.below(4) == 0 {
        random.damage(&mut out);
    }
    out
}

/// A run of frames that are mostly well formed, in a random order.
fn frames(random: &mut Random, response: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if random.below(10) != 0 {
        frame::write_settings(&mut out, &[]);
    }
    if random.below(2) == 0 {
        // A whole exchange, so that what follows acts on open streams.
        let flags = random.pick(&[4, 5]);
        let block = block(random, response);
        raw(&mut out, kind::HEADERS, flags, 1, &block);
        if flags == 4 {
            raw(&mut out, kind::DATA, random.pick(&[0, 1]), 1, b"hello");
        }
    }
    for _ in 0..1 + random.below(12) {
        let stream = random.pick(&[0, 1, 1, 3, 3, 5, 7, 2, 0x7fff_ffff]);
        let flags = random.pick(&[0, 1, 4, 4, 5, 5, 0x0c, 0x24, 0x2d, 0xff]);
        let window = random.pick(&[0, 1, 1000, 0x7fff_ffff, u32::MAX]);
        match random.below(12) {
            0..=3 => {
                let block = block(random, response);
                raw(&mut out, kind::HEADERS, flags, stream, &block);
            }
            4 | 5 => raw(&mut out, kind::DATA, flags, stream, &random.bytes(20)),
            6 => frame::write_window_update(&mut out, stream, window),
            7 => {
                let setting = random.below(8) as u16;
                frame::write_settings(&mut out, &[(setting, window)]);
            }
            8 => frame::write_rst_stream(&mut out, stream, ErrorCode::Cancel),
            9 => {
                let block = block(random, response);
                raw(&mut out, kind::CONTINUATION, flags, stream, &block);
            }
            10 => frame::write_goaway(&mut out, stream, ErrorCode::NoError),
            _ => raw(
                &mut out,
                random.below(12) as u8,
                flags,
                stream,
                &random.bytes(12),
            ),
        }
    }
    if random.below(4) == 0 {
        random.damage(&mut out);
    }
    out
}

#[test]
fn http2_server() {
    let mut random = Random(0x5555_aaaa_1234_4321);
    let mut requests = 0;
    for _ in 0..rounds(6_000) {
        let mut conn = Connection::new(Config::default(), 0);
        let mut input = PREFACE.to_vec();
        input.extend(frames(&mut random, false));
        let mut held = Vec::new();
        let mut out = Vec::new();
        let mut now = 0;
        for piece in input.chunks(1 + random.below(200)) {
            held.extend_from_slice(piece);
            now += random.below(20_000) as u64;
            let streamed = random.below(3) == 0;
            let used = conn.receive_with(&held, now, &mut |_| streamed);
            assert!(used <= held.len());
            held.drain(..used);
            while let Some(event) = conn.poll_event() {
                match event {
                    Event::Request(req) => {
                        requests += 1;
                        let stream = req.stream();
                        conn.recycle(req);
                        let body = random.bytes(3000);
                        let response = Response::new(StatusCode::OK).body(body);
                        conn.respond(stream, response, random.below(5) == 0, now);
                    }
                    Event::Open(req) => {
                        let stream = req.stream();
                        conn.send_head(stream, StatusCode::OK, &HeaderList::new(), false, now);
                        conn.send_data(stream, &mut random.bytes(100));
                        if random.below(2) == 0 {
                            conn.finish(stream, None, now);
                        } else {
                            conn.cancel(stream, ErrorCode::Internal);
                        }
                    }
                    Event::Data(stream) => {
                        let mut data = Vec::new();
                        conn.read(stream, &mut data);
                        conn.release(stream, data.len() + random.below(3));
                    }
                    Event::End(_) | Event::Reset(_) => {}
                }
            }
            conn.transmit(&mut out, now);
            if conn.deadline().is_some_and(|at| at <= now) {
                conn.handle_timeout(now);
                assert!(conn.deadline().is_none_or(|at| at > now), "it would spin");
            }
        }
        conn.go_away();
        conn.transmit(&mut out, now);
        assert!(out.len() < 100_000);
    }
    assert!(requests > 200, "{requests}");
}

#[test]
fn http2_client() {
    let mut random = Random(0x7777_0000_8888_1111);
    let mut heads = 0;
    for _ in 0..rounds(6_000) {
        let mut conn = ClientConnection::new(ClientConfig::default());
        let head = RequestHead {
            method: "POST",
            scheme: "http",
            authority: "a",
            path: "/",
        };
        for _ in 0..3 {
            if let Ok(id) = conn.open(&head, [("x-a", "b")], random.below(2) == 0) {
                conn.send_data(id, &mut random.bytes(200));
            }
        }
        let input = frames(&mut random, true);
        let mut held = Vec::new();
        let mut out = Vec::new();
        for piece in input.chunks(1 + random.below(200)) {
            held.extend_from_slice(piece);
            let used = conn.receive(&held);
            assert!(used <= held.len());
            held.drain(..used);
            while let Some(event) = conn.poll_event() {
                match event {
                    ClientEvent::Head(..) => heads += 1,
                    ClientEvent::Data(id) => {
                        let mut data = Vec::new();
                        conn.read(id, &mut data);
                        conn.release(id, data.len());
                    }
                    ClientEvent::End(id) | ClientEvent::Reset(id, _) => conn.close(id),
                    ClientEvent::Trailers(..) => {}
                }
            }
            conn.transmit(&mut out);
        }
        conn.lost();
        assert!(out.len() < 100_000);
    }
    assert!(heads > 500, "{heads}");
}

#[test]
fn hpack_blocks() {
    let mut random = Random(0x3141_5926_5358_9793);
    for _ in 0..rounds(3_000) {
        let mut decoder = Decoder::new(4096);
        for _ in 0..10 {
            let mut input = if random.below(3) == 0 {
                random.bytes(60)
            } else {
                block(&mut random, false)
            };
            random.damage(&mut input);
            let mut size = 0;
            let result = decoder.decode(&input, |name, value| {
                size += name.len() + value.len();
                size < 100_000
            });
            if result.is_err() {
                break;
            }
        }
    }
}
