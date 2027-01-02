//! Random and damaged HTTP/3 over QUIC, from a client that completes the
//! handshake and then sends what it likes: the server must return, without
//! panicking and without growing.

#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    missing_docs
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kinetio_http_codec::request::RequestBuf;
use kinetio_http_core::{HeaderList, Response, StatusCode};
use kinetio_http_h3::{qpack, Config, Connection, Event};
use kinetio_http_quic::conn::{default_limits, Connection as Quic, CID_LEN};
use kinetio_http_quic::frame::{self, Frame};
use kinetio_http_quic::keys::{self, Keys};
use kinetio_http_quic::{packet, params, varint};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::quic::{ClientConnection, KeyChange, Space, Version};

thread_local! {
    /// Bytes in use on this thread, which is one test's.
    static IN_USE: Cell<usize> = const { Cell::new(0) };
}

fn count(freed: usize, taken: usize) {
    let _ = IN_USE.try_with(|n| n.set(n.get().wrapping_add(taken).wrapping_sub(freed)));
}

struct Counting;

// SAFETY: defers to the system allocator; the counter has no effect on
// the memory returned.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(0, layout.size());
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(layout.size(), 0);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(layout.size(), new_size);
        // SAFETY: same contract as the caller's.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kinetio-http-tls/tests/fixtures")
        .join(name)
}

fn tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let chain: Vec<_> = CertificateDer::pem_file_iter(fixture("chain.pem"))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(fixture("pkcs8.pem")).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    server.alpn_protocols = vec![b"h3".to_vec()];
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(fixture("ca.pem")).unwrap() {
        roots.add(ca.unwrap()).unwrap();
    }
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"h3".to_vec()];
    (Arc::new(server), Arc::new(client))
}

const ORIGINAL_DCID: [u8; 8] = [7; 8];
const CLIENT_CID: [u8; 8] = [9; 8];
const SERVER_CID: [u8; CID_LEN] = [5; CID_LEN];

/// Packet number spaces, by index.
const INITIAL: usize = 0;
const HANDSHAKE: usize = 1;
const APP: usize = 2;

/// Just enough of a QUIC client: no loss recovery, no flow control.
struct Client {
    tls: ClientConnection,
    /// The keys of each space: what this end sends with, and receives with.
    keys: [Option<(Keys, Keys)>; 3],
    next_packet: [u64; 3],
    sent: [u64; 3],
    received: [u64; 3],
    /// The last packet that came, in each space.
    largest: [Option<u64>; 3],
    /// How many bytes have come on the first request's stream.
    answer: u64,
}

impl Client {
    fn new(config: Arc<rustls::ClientConfig>) -> Client {
        // A client's parameters are the server's without the original
        // connection ID, which comes first.
        let mut parameters = params::encode_server(&default_limits(), &[], &CLIENT_CID);
        parameters.drain(..2);
        let name = "localhost".try_into().unwrap();
        let tls = ClientConnection::new(config, Version::V1, name, parameters).unwrap();
        Client {
            tls,
            keys: [keys::initial(&ORIGINAL_DCID), None, None],
            next_packet: [0; 3],
            sent: [0; 3],
            received: [0; 3],
            largest: [None; 3],
            answer: 0,
        }
    }

    /// A datagram of one packet carrying `frames`.
    fn packet(&mut self, space: usize, frames: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let building = match space {
            INITIAL => {
                packet::begin_long(&mut out, packet::Kind::Initial, &SERVER_CID, &CLIENT_CID)
            }
            HANDSHAKE => {
                packet::begin_long(&mut out, packet::Kind::Handshake, &SERVER_CID, &CLIENT_CID)
            }
            _ => packet::begin_short(&mut out, &SERVER_CID, false),
        };
        out.extend_from_slice(frames);
        // Initial datagrams must be large, and all must be long enough to
        // sample.
        let least = if space == INITIAL { 1200 } else { 40 };
        out.resize(out.len().max(least), 0);
        let number = self.next_packet[space];
        self.next_packet[space] += 1;
        packet::finish(
            &mut out,
            building,
            number,
            &self.keys[space].as_ref().unwrap().0,
        );
        out
    }

    /// Send what TLS has to say.
    fn handshake(&mut self, server: &mut Connection, now: u64) {
        loop {
            let space = self.keys.iter().rposition(Option::is_some).unwrap();
            let mut data = Vec::new();
            let change = self.tls.write_hs(&mut data);
            if !data.is_empty() {
                let mut frames = Vec::new();
                frame::write_crypto(&mut frames, self.sent[space], &data);
                self.sent[space] += data.len() as u64;
                let mut datagram = self.packet(space, &frames);
                server.receive(now, &mut datagram, &mut |_| false);
            }
            let (space, keys) = match change {
                Some(KeyChange::Handshake { keys }) => (HANDSHAKE, keys),
                Some(KeyChange::OneRtt { keys, .. }) => (APP, keys),
                None => return,
            };
            let own = |keys: rustls::quic::DirectionalKeys| Keys {
                packet: keys.packet,
                header: keys.header,
            };
            self.keys[space] = Some((own(keys.local), own(keys.remote)));
        }
    }

    /// Read a datagram, handing its handshake messages to TLS, which may
    /// then have the keys of the next packet in it.
    fn read(&mut self, server: &mut Connection, mut datagram: &mut [u8]) {
        while !datagram.is_empty() {
            let Ok(header) = packet::parse(datagram, CLIENT_CID.len()) else {
                return; // Padding.
            };
            let space = match header.kind {
                packet::Kind::Initial => INITIAL,
                packet::Kind::Handshake => HANDSHAKE,
                _ => APP,
            };
            let (len, at) = (header.len, header.pn_offset());
            let (packet, rest) = datagram.split_at_mut(len);
            datagram = rest;
            let Some((_, keys)) = &self.keys[space] else {
                continue;
            };
            let largest = self.largest[space];
            let opened = packet::open(packet, at, space != APP, keys, largest, None).unwrap();
            self.largest[space] = Some(opened.packet_number);
            let mut payload = &packet[opened.payload];
            while !payload.is_empty() {
                // Frames only a server sends are not read; they come last.
                let Ok(frame) = frame::read(&mut payload) else {
                    break;
                };
                if let Frame::Crypto { offset, data } = frame {
                    if offset == self.received[space] {
                        self.received[space] += data.len() as u64;
                        let level = match space {
                            INITIAL => Space::Initial,
                            HANDSHAKE => Space::Handshake,
                            _ => Space::ApplicationData,
                        };
                        self.tls.read_hs_in_space(data, level).unwrap();
                    }
                } else if let Frame::Stream { id: 0, data, .. } = frame {
                    self.answer += data.len() as u64;
                }
            }
            self.handshake(server, 0);
        }
    }

    /// A datagram that acknowledges all that came, and makes room for more
    /// of the answer to the first request.
    fn acknowledge(&mut self) -> Vec<u8> {
        let mut frames = Vec::new();
        let limit = self.answer + (1 << 20);
        frame::write_ack(&mut frames, 0, &[(0, self.largest[APP].unwrap())]);
        frame::write_simple(&mut frames, frame::kind::MAX_DATA, &[limit]);
        frame::write_simple(&mut frames, frame::kind::MAX_STREAM_DATA, &[0, limit]);
        self.packet(APP, &frames)
    }
}

/// The QUIC frames of a request without a body, which is the first one.
fn get() -> Vec<u8> {
    let mut section = Vec::new();
    qpack::begin(&mut section);
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "a"),
    ] {
        qpack::field(&mut section, name.as_bytes(), value.as_bytes(), false);
    }
    let mut request = vec![1, section.len() as u8];
    request.extend(section);
    let mut frames = Vec::new();
    frame::write_stream(&mut frames, 0, 0, &request, true);
    frames
}

/// A server connection and a client that has completed the handshake.
fn connect(tls: &(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)) -> (Connection, Client) {
    connect_with(tls, Config::default())
}

/// [`connect`] with other limits on requests.
fn connect_with(
    tls: &(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>),
    config: Config,
) -> (Connection, Client) {
    let quic = Quic::accept(
        tls.0.clone(),
        default_limits(),
        &ORIGINAL_DCID,
        &CLIENT_CID,
        SERVER_CID,
        0,
    )
    .unwrap();
    let mut server = Connection::new(quic, config);
    let mut client = Client::new(tls.1.clone());
    client.handshake(&mut server, 0);
    let mut datagram = Vec::new();
    while server.transmit(0, &mut datagram) {
        client.read(&mut server, &mut datagram);
        datagram.clear();
    }
    assert!(server.quic().is_established());
    (server, client)
}

/// HTTP/3 frames for one stream, mostly well formed.
fn http3(random: &mut Random) -> Vec<u8> {
    let mut out = Vec::new();
    for n in 0..1 + random.below(4) {
        let mut payload = Vec::new();
        // Most mistakes end the connection, so they are kept rare.
        let kind = if random.below(20) == 0 {
            random.pick(&[0u64, 1, 2, 3, 4, 5, 7, 13])
        } else if n == 0 {
            1
        } else {
            random.pick(&[0, 0x21])
        };
        if kind == 1 {
            qpack::begin(&mut payload);
            for (name, value) in [
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/x"),
                (":authority", "a"),
                ("cookie", "a=b"),
                ("content-length", "3"),
            ] {
                let chance = if name == "content-length" { 2 } else { 20 };
                if random.below(chance) != 0 {
                    qpack::field(&mut payload, name.as_bytes(), value.as_bytes(), false);
                }
            }
            if random.below(20) == 0 {
                random.damage(&mut payload);
            }
        } else {
            payload = random.bytes(12);
        }
        varint::write(&mut out, kind);
        varint::write(&mut out, payload.len() as u64);
        out.extend(payload);
    }
    if random.below(20) == 0 {
        random.damage(&mut out);
    }
    out
}

/// QUIC frames for one packet, mostly well formed.
fn quic(random: &mut Random, turn: u64) -> Vec<u8> {
    let mut out = Vec::new();
    if turn == 0 {
        // The control stream with empty SETTINGS.
        frame::write_stream(&mut out, 2, 0, &[0, 4, 0], false);
    }
    if random.below(5) != 0 {
        // Nothing wrong with QUIC, so that the connection lives on.
        let data = http3(random);
        frame::write_stream(&mut out, 4 * (turn + 1), 0, &data, random.below(8) != 0);
        return out;
    }
    for _ in 0..1 + random.below(5) {
        let id = random.pick(&[4, 4, 8, 8, 12, 16, 2, 6, 10, 1, 3, 400, (1 << 62) - 4]);
        let number = random.next() >> random.pick(&[2, 20, 40, 44]) & ((1 << 62) - 1);
        match random.below(10) {
            0..=4 => {
                let offset = if random.below(4) == 0 { number } else { 0 };
                let data = http3(random);
                frame::write_stream(&mut out, id, offset, &data, random.below(2) == 0);
            }
            5 => {
                let first = number.min((1 << 62) - 10);
                frame::write_ack(&mut out, number, &[(first, first + 3)]);
            }
            6 => {
                // Every simple frame, with too few, enough or too many fields.
                let kind = random.below(0x20) as u8;
                let fields = [id, number, number / 2];
                frame::write_simple(&mut out, kind, &fields[..random.below(4)]);
            }
            7 => frame::write_crypto(&mut out, number, &random.bytes(20)),
            8 => out.extend(random.bytes(20)),
            _ if random.below(8) == 0 => frame::write_close(&mut out, number, true, b"bye"),
            _ => out.push(1),
        }
    }
    if random.below(5) == 0 {
        random.damage(&mut out);
    }
    out.truncate(1300);
    out
}

fn serve(server: &mut Connection, random: &mut Random, now: u64) -> usize {
    let mut requests = 0;
    while let Some(event) = server.poll_event() {
        match event {
            Event::Request(id, req) => {
                requests += 1;
                server.recycle(req);
                let response = Response::new(StatusCode::OK).body(random.bytes(3000));
                server.respond(id, response, random.below(5) == 0);
            }
            Event::Open(id, _) => {
                server.send_head(id, StatusCode::OK, &HeaderList::new(), false);
                server.send_data(id, &mut random.bytes(100));
                if random.below(2) == 0 {
                    server.finish(id, None);
                } else {
                    server.cancel(id);
                }
            }
            Event::Data(id) => server.read(id, &mut Vec::new()),
            Event::End(_) | Event::Reset(_) => {}
        }
    }
    let mut datagrams = 0;
    let mut out = Vec::new();
    while server.transmit(now, &mut out) {
        out.clear();
        datagrams += 1;
        assert!(datagrams < 1000, "it never stops sending");
    }
    requests
}

/// The datagrams of a large response are full, so all but the last can go
/// to the kernel as one batch.
#[test]
fn a_large_response_fills_its_datagrams() {
    let (mut server, mut client) = connect(&tls());
    server.receive(0, &mut client.packet(APP, &get()), &mut |_| false);
    let Some(Event::Request(id, _)) = server.poll_event() else {
        panic!("no request");
    };
    let body = vec![b'x'; 5000];
    server.respond(id, Response::new(StatusCode::OK).body(body), false);
    let mut sizes = Vec::new();
    let mut out = Vec::new();
    while server.transmit(0, &mut out) {
        sizes.push(out.len());
        out.clear();
    }
    let last = sizes.pop().unwrap();
    assert!(last <= 1200 && sizes.len() >= 4, "{sizes:?}, {last}");
    assert!(sizes.iter().all(|&size| size == 1200), "{sizes:?}");
}

/// A connection keeps nothing of a large message: not of one it has sent on
/// a stream that goes on, and not of a request that has been answered.
#[test]
fn a_large_message_leaves_no_room_behind() {
    const LARGE: usize = 6 << 20;
    const LITTLE: usize = 2 << 20;
    let (mut server, mut client) = connect(&tls());
    server.receive(0, &mut client.packet(APP, &get()), &mut |_| true);
    let Some(Event::Open(id, _)) = server.poll_event() else {
        panic!("no request");
    };
    server.send_head(id, StatusCode::OK, &HeaderList::new(), false);
    let before = IN_USE.get();
    let mut now = 0;
    for len in [100, LARGE, 100] {
        server.send_data(id, &mut vec![b'x'; len]);
        let expected = client.answer + len as u64;
        while client.answer < expected {
            now += 10_000;
            assert!(now < 10_000_000, "{} of {expected}", client.answer);
            let mut datagram = Vec::new();
            while server.transmit(now, &mut datagram) {
                client.read(&mut server, &mut datagram);
                datagram.clear();
            }
            server.receive(now, &mut client.acknowledge(), &mut |_| true);
        }
        assert_eq!(server.buffered(id), Some(0));
        let more = IN_USE.get().saturating_sub(before);
        assert!(more < LITTLE, "{more} bytes more in use after {len}");
    }

    let mut request = RequestBuf::default();
    request.body_mut().resize(LARGE, b'x');
    server.recycle(request);
    let more = IN_USE.get().saturating_sub(before);
    assert!(more < LITTLE, "{more} bytes more in use after a request");
}

/// A second, in microseconds.
const SECOND: u64 = 1_000_000;

/// A connection whose requests have a second.
fn hurried() -> (Connection, Client) {
    let config = Config {
        request_timeout: SECOND,
        ..Config::default()
    };
    connect_with(&tls(), config)
}

/// Send what there is to send, and read it.
fn exchange(server: &mut Connection, client: &mut Client, now: u64) {
    let mut datagram = Vec::new();
    while server.transmit(now, &mut datagram) {
        client.read(server, &mut datagram);
        datagram.clear();
    }
}

/// The start of a request, or that and the start of its body.
fn part_of_a_request(has_head: bool) -> Vec<u8> {
    let mut whole = get();
    let Ok(Frame::Stream { data, .. }) = frame::read(&mut whole.as_slice()) else {
        panic!("no stream");
    };
    let mut data = data.to_vec();
    if has_head {
        data.extend([0, 9, b'x']);
    } else {
        data.truncate(5);
    }
    whole.clear();
    frame::write_stream(&mut whole, 0, 0, &data, false);
    whole
}

/// A client that sends a request a little at a time holds its place for no
/// longer than over HTTP/1.1.
#[test]
fn a_request_that_does_not_arrive_in_time_is_answered() {
    for has_head in [false, true] {
        let (mut server, mut client) = hurried();
        let start = SECOND / 2;
        let part = part_of_a_request(has_head);
        server.receive(start, &mut client.packet(APP, &part), &mut |_| false);
        exchange(&mut server, &mut client, start);
        assert!(server.deadline().is_some_and(|at| at <= start + SECOND));
        server.on_timeout(start + SECOND - 1);
        exchange(&mut server, &mut client, start + SECOND - 1);
        assert_eq!((server.active(), client.answer), (1, 0));
        server.on_timeout(start + SECOND);
        exchange(&mut server, &mut client, start + SECOND);
        assert_eq!(server.active(), 0);
        assert!(client.answer > 0 && server.poll_event().is_none());
        assert!(!server.quic().is_closed());
    }
}

/// How long the body of a streamed request may take is its handler's to say.
#[test]
fn a_streamed_body_may_take_its_time() {
    let (mut server, mut client) = hurried();
    let part = part_of_a_request(true);
    server.receive(0, &mut client.packet(APP, &part), &mut |_| true);
    server.on_timeout(3 * SECOND);
    assert!(matches!(server.poll_event(), Some(Event::Open(0, _))));
    assert!(matches!(server.poll_event(), Some(Event::Data(0))));
    assert!(server.poll_event().is_none() && server.active() == 1);
}

/// A response is given up once the client has taken none of it for as long
/// as a request may take, and not because all of it takes longer.
#[test]
fn a_response_that_nobody_reads_is_abandoned() {
    let (mut server, mut client) = hurried();
    server.receive(0, &mut client.packet(APP, &get()), &mut |_| true);
    assert!(matches!(server.poll_event(), Some(Event::Open(0, _))));
    assert!(matches!(server.poll_event(), Some(Event::End(0))));
    // The handler took its time; that is not the client's fault.
    let mut now = 3 * SECOND;
    server.set_now(now);
    server.send_head(0, StatusCode::OK, &HeaderList::new(), false);
    server.send_data(0, &mut vec![b'x'; 6 << 20]);
    for round in 0..4 {
        let before = client.answer;
        now += SECOND * 9 / 10;
        server.on_timeout(now);
        // A little, and then so much that there is as much in between as
        // before.
        let much = if round == 0 { 1 } else { 700_000 };
        while client.answer < before + much {
            assert_eq!(server.active(), 1, "given up after {} bytes", client.answer);
            exchange(&mut server, &mut client, now);
            server.receive(now, &mut client.acknowledge(), &mut |_| true);
        }
        let event = server.poll_event();
        assert!(
            client.answer > before && event.is_none(),
            "{before} {} {event:?}",
            client.answer
        );
    }
    let read = client.answer;
    assert!(read > 1 << 20, "{read}");
    server.on_timeout(now + SECOND - 1);
    assert!(server.poll_event().is_none() && server.buffered(0) > Some(0));
    // When it took something last is only looked at once it may be late.
    server.on_timeout(now + SECOND);
    server.on_timeout(now + 2 * SECOND);
    assert!(matches!(server.poll_event(), Some(Event::Reset(0))));
    assert_eq!(server.active(), 0);
}

#[test]
fn after_the_handshake() {
    let tls = tls();
    let mut random = Random(0x6a09_e667_f3bc_c908);
    let (mut requests, mut packets) = (0, 0);
    for _ in 0..rounds(300) {
        let (mut server, mut client) = connect(&tls);
        let mut now = 0;
        // One proper request, to show that the client is not at fault.
        server.receive(now, &mut client.packet(APP, &get()), &mut |_| false);
        assert_eq!(serve(&mut server, &mut random, now), 1);
        for n in 0..20 {
            now += random.below(200_000) as u64;
            let frames = quic(&mut random, n);
            let mut datagram = client.packet(APP, &frames);
            packets += 1;
            let streamed = random.below(3) == 0;
            server.receive(now, &mut datagram, &mut |_| streamed);
            requests += serve(&mut server, &mut random, now);
            // Timers that have expired must move on, or a driver would spin.
            let mut fired = 0;
            while server.deadline().is_some_and(|at| at <= now) {
                server.on_timeout(now);
                requests += serve(&mut server, &mut random, now);
                fired += 1;
                assert!(fired < 100, "its timer does not move");
            }
            if server.quic().is_closing() || server.quic().is_closed() {
                break;
            }
        }
    }
    assert!(requests > 100 && packets > 1000, "{requests} {packets}");
}

#[test]
fn before_the_handshake() {
    let tls = tls();
    let mut random = Random(0xbb67_ae85_84ca_a73b);
    for _ in 0..rounds(300) {
        let quic_connection = Quic::accept(
            tls.0.clone(),
            default_limits(),
            &ORIGINAL_DCID,
            &CLIENT_CID,
            SERVER_CID,
            0,
        )
        .unwrap();
        let mut server = Connection::new(quic_connection, Config::default());
        let mut client = Client::new(tls.1.clone());
        for n in 0..10 {
            let mut frames = Vec::new();
            if random.below(2) == 0 {
                let mut hello = Vec::new();
                let _ = client.tls.write_hs(&mut hello);
                random.damage(&mut hello);
                hello.truncate(1000);
                frame::write_crypto(&mut frames, client.sent[INITIAL], &hello);
                client.sent[INITIAL] += hello.len() as u64;
            } else {
                frames = quic(&mut random, n);
            }
            let mut datagram = client.packet(INITIAL, &frames);
            if random.below(4) == 0 {
                random.damage(&mut datagram);
            }
            server.receive(n * 1000, &mut datagram, &mut |_| false);
            serve(&mut server, &mut random, n * 1000);
            let mut junk = random.bytes(100);
            server.receive(n * 1000, &mut junk, &mut |_| false);
        }
    }
}

#[test]
fn headers_and_field_sections() {
    let mut random = Random(0x3c6e_f372_fe94_f82b);
    let mut scratch = Vec::new();
    for _ in 0..rounds(40_000) {
        let mut section = Vec::new();
        qpack::begin(&mut section);
        qpack::field(&mut section, b":path", b"/index", false);
        qpack::field(&mut section, b"x-name", b"value", random.below(2) == 0);
        random.damage(&mut section);
        let mut size = 0;
        let _ = qpack::decode(&section, &mut scratch, |name, value| {
            size += name.len() + value.len();
        });
        assert!(size < 100_000);
        let _ = params::decode_client(&random.bytes(60), &CLIENT_CID);
        let bytes = random.bytes(60);
        let mut data = &bytes[..];
        while !data.is_empty() && frame::read(&mut data).is_ok() {}
        let _ = packet::parse(&bytes, CID_LEN);
        let _ = packet::long_header_ids(&bytes);
    }
}
