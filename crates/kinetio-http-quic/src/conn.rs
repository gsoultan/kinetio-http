//! One QUIC connection, server side, free of I/O.
//!
//! The caller owns the socket and the clock. It hands in datagrams with
//! [`Connection::receive`], collects datagrams to send from
//! [`Connection::transmit`] until there are none, and calls
//! [`Connection::on_timeout`] when [`Connection::deadline`] passes. Times
//! are microseconds on any clock that never goes backwards.

use std::any::Any;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use rustls::quic::{KeyChange, PacketKeySet, Secrets, Space as TlsSpace, Version};

use crate::frame::{self, error, AckRanges, Frame};
use crate::keys::{self, Keys};
use crate::packet::{self, Kind};
use crate::params::{self, Limits};
use crate::ranges::RangeSet;
use crate::recovery::{Recovery, MAX_DATAGRAM, PACKET_THRESHOLD};
use crate::stream::{RecvBuf, RecvError, SendBuf};

/// The length of the connection IDs this server issues.
pub const CID_LEN: usize = 8;
/// Bytes of a stream a connection holds unacknowledged before
/// [`Connection::stream_write`] stops accepting more.
const SEND_BUFFER: usize = 512 * 1024;
/// Handshake bytes buffered ahead of a gap, per level.
const CRYPTO_BUFFER: u64 = 64 * 1024;
/// The ACK ranges written into one frame, and read from one.
const ACK_RANGES: usize = 16;
/// Room an ACK frame of that many ranges can need.
const ACK_ROOM: usize = 1 + 8 + 8 + 2 + 8 + (ACK_RANGES - 1) * 16;
/// Room a control frame can need.
const CONTROL_ROOM: usize = 32;
/// How long after the first unacknowledged packet an acknowledgement is
/// sent at the latest: the `max_ack_delay` this server declares.
const MAX_ACK_DELAY: u64 = 25_000;
/// The least time between two CONNECTION_CLOSE packets sent in reply to
/// packets that keep arriving.
const CLOSE_INTERVAL: u64 = 20_000;

/// The limits this server declares to clients, unless told otherwise.
#[must_use]
pub fn default_limits() -> Limits {
    Limits {
        max_idle_timeout: 30_000,
        max_udp_payload_size: 65_527,
        initial_max_data: 1 << 20,
        initial_max_stream_data_bidi_local: 256 * 1024,
        initial_max_stream_data_bidi_remote: 256 * 1024,
        initial_max_stream_data_uni: 256 * 1024,
        initial_max_streams_bidi: 100,
        initial_max_streams_uni: 100,
        ack_delay_exponent: 3,
        max_ack_delay: MAX_ACK_DELAY / 1000,
    }
}

/// Something the application should know about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The handshake is complete: streams may be used.
    Established,
    /// A stream has data to read, has ended, or was reset by the peer.
    /// Call [`Connection::stream_read`].
    Readable(u64),
    /// A stream that refused data has room again.
    Writable(u64),
    /// The peer no longer wants what is sent on this stream; the stream
    /// has been reset with the peer's code.
    Stopped {
        /// The stream.
        id: u64,
        /// The peer's reason.
        code: u64,
    },
    /// The connection is over.
    Closed(Closed),
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Closed {
    /// The peer closed it.
    ByPeer {
        /// The error code.
        code: u64,
        /// Whether the code is the application protocol's.
        application: bool,
    },
    /// This end closed it: the application, or a protocol error.
    Locally {
        /// The error code.
        code: u64,
        /// Whether the code is the application protocol's.
        application: bool,
    },
    /// Nothing arrived for the idle timeout.
    TimedOut,
}

/// A stream operation could not be carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// There is no such stream, or not in that direction, or it is done.
    Unknown,
    /// The peer reset the stream with this code.
    Reset(u64),
    /// The peer asked for sending to stop, with this code.
    Stopped(u64),
    /// The stream was already finished or reset by this end.
    Finished,
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StreamError::Unknown => f.write_str("no such stream"),
            StreamError::Reset(code) => write!(f, "stream reset by the peer with code {code}"),
            StreamError::Stopped(code) => write!(f, "stream stopped by the peer with code {code}"),
            StreamError::Finished => f.write_str("stream already finished"),
        }
    }
}

impl std::error::Error for StreamError {}

/// A packet number space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpaceId {
    Initial,
    Handshake,
    App,
}

const SPACES: [SpaceId; 3] = [SpaceId::Initial, SpaceId::Handshake, SpaceId::App];

/// What a sent packet carried that matters when it is acknowledged or
/// lost.
#[derive(Clone, Copy, Debug)]
enum SentFrame {
    Crypto {
        offset: u64,
        len: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        len: u64,
        fin: bool,
    },
    ResetStream(u64),
    StopSending(u64),
    MaxData,
    MaxStreamData(u64),
    MaxStreams {
        bidirectional: bool,
    },
    HandshakeDone,
    RetireConnectionId(u64),
}

/// An ack-eliciting packet that is in flight.
#[derive(Debug)]
struct Sent {
    number: u64,
    time: u64,
    size: u64,
    frames: Vec<SentFrame>,
}

struct Space {
    rx: Option<Keys>,
    tx: Option<Keys>,
    /// Packet numbers received, for duplicate detection and ACK frames.
    received: RangeSet,
    /// When the packet with the largest number arrived.
    largest_received_at: u64,
    /// Ack-eliciting packets received since the last ACK was sent.
    unacked: u32,
    /// When an ACK has to be sent, if one is owed.
    ack_deadline: Option<u64>,
    next_number: u64,
    largest_acked: Option<u64>,
    /// Ack-eliciting packets in flight, in the order sent.
    sent: VecDeque<Sent>,
    /// When the next packet is declared lost by time.
    loss_time: Option<u64>,
    last_eliciting_sent: u64,
    /// Probe packets owed after a probe timeout.
    probes: u8,
    crypto_recv: RecvBuf,
    crypto_send: SendBuf,
}

impl Space {
    fn new() -> Space {
        Space {
            rx: None,
            tx: None,
            received: RangeSet::new(),
            largest_received_at: 0,
            unacked: 0,
            ack_deadline: None,
            next_number: 0,
            largest_acked: None,
            sent: VecDeque::new(),
            loss_time: None,
            last_eliciting_sent: 0,
            probes: 0,
            crypto_recv: RecvBuf::default(),
            crypto_send: SendBuf::default(),
        }
    }

    fn crypto_pending(&self) -> bool {
        self.crypto_send.has_lost() || self.crypto_send.has_unsent()
    }
}

struct Spaces {
    initial: Space,
    handshake: Space,
    app: Space,
}

impl Spaces {
    fn get(&mut self, id: SpaceId) -> &mut Space {
        match id {
            SpaceId::Initial => &mut self.initial,
            SpaceId::Handshake => &mut self.handshake,
            SpaceId::App => &mut self.app,
        }
    }

    fn peek(&self, id: SpaceId) -> &Space {
        match id {
            SpaceId::Initial => &self.initial,
            SpaceId::Handshake => &self.handshake,
            SpaceId::App => &self.app,
        }
    }
}

/// The half of a stream that receives.
#[derive(Default)]
struct RecvHalf {
    buf: RecvBuf,
    /// The highest offset the peer may send, as last declared.
    max: u64,
    /// Bytes already returned to the connection's flow control window.
    credited: u64,
    /// The peer's reset code, once it has reset the stream.
    reset: Option<u64>,
    /// The application does not want the data: it is discarded.
    stopped: bool,
    /// Whether the application has been told there is something to read
    /// and has not read since.
    notified: bool,
    /// The application has seen the end: nothing more will be read.
    done: bool,
}

/// The half of a stream that sends.
#[derive(Default)]
struct SendHalf {
    buf: SendBuf,
    /// The highest offset the peer accepts.
    max: u64,
    /// The application has finished the stream.
    fin: bool,
    fin_sent: bool,
    fin_acked: bool,
    /// The code this end reset the stream with.
    reset: Option<u64>,
    reset_acked: bool,
    /// The peer's STOP_SENDING code.
    stopped: Option<u64>,
    /// The application was refused room and waits to hear of some.
    wants_room: bool,
}

impl SendHalf {
    fn is_done(&self) -> bool {
        self.reset_acked || (self.reset.is_none() && self.fin_acked && self.buf.is_drained())
    }

    /// Whether there is something to put in a STREAM frame, flow control
    /// aside.
    fn has_pending(&self) -> bool {
        self.reset.is_none()
            && (self.buf.has_lost() || self.buf.has_unsent() || (self.fin && !self.fin_sent))
    }
}

#[derive(Default)]
struct Stream {
    recv: Option<RecvHalf>,
    send: Option<SendHalf>,
    /// In the queue of streams with data to send.
    queued: bool,
    /// Control frames owed for this stream.
    reset_pending: bool,
    stop_pending: Option<u64>,
    max_data_pending: bool,
    control_queued: bool,
}

impl Stream {
    fn is_done(&self) -> bool {
        self.recv.as_ref().is_none_or(|recv| recv.done)
            && self.send.as_ref().is_none_or(SendHalf::is_done)
            && !self.reset_pending
            && self.stop_pending.is_none()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Handshaking,
    Established,
    /// This end closed: CONNECTION_CLOSE is repeated to a peer that keeps
    /// sending, until the time given.
    Closing(u64),
    /// The peer closed: nothing is sent, until the time given.
    Draining(u64),
    Closed,
}

/// A local reason to close.
#[derive(Clone, Debug)]
struct Close {
    code: u64,
    application: bool,
    reason: Vec<u8>,
}

/// What `build_packet` should do about padding.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pad {
    No,
    /// Fill the datagram.
    Fill,
    /// Fill the datagram unless this much room is left for another packet
    /// after this one.
    UnlessRoom(usize),
}

/// The TLS alert for a fault of this end.
const INTERNAL_ERROR: u8 = 80;

/// What a host keeps for the requests of a connection.
pub type Mark = Option<Arc<dyn Any + Send + Sync>>;

/// The TLS settings for one connection.
pub struct Chosen {
    /// The settings.
    pub tls: Arc<rustls::ServerConfig>,
    /// The host name they were chosen for, in lowercase. The handshake
    /// fails if it turns out to be about another.
    pub server_name: Option<String>,
    /// For [`Connection::mark`].
    pub mark: Mark,
}

/// Picks the settings of a connection from what the client has sent of its
/// first handshake message. `Ok(None)` asks to be called again with more
/// of it; an error is the TLS alert that turns the client away.
pub type Choose = Box<dyn Fn(&[u8]) -> Result<Option<Chosen>, u8>>;

/// A connection whose settings await the client's hello.
struct Waiting {
    choose: Choose,
    /// The transport parameters, which go into the handshake.
    parameters: Vec<u8>,
    hello: Vec<u8>,
}

/// One QUIC connection. See the [module](self) for how to drive it.
pub struct Connection {
    /// While the settings are awaited, one with settings that will not be
    /// used, which is given nothing.
    tls: rustls::quic::ServerConnection,
    waiting: Option<Waiting>,
    mark: Mark,
    state: State,
    spaces: Spaces,
    recovery: Recovery,
    /// The level handshake bytes from TLS are sent at.
    write_level: SpaceId,
    /// The secrets later 1-RTT keys are derived from, the keys that
    /// follow the current ones, and the current key phase.
    secrets: Option<Secrets>,
    next_keys: Option<PacketKeySet>,
    key_phase: bool,

    /// The ID this server chose, which the client addresses it by.
    local_cid: [u8; CID_LEN],
    /// The ID the client is addressed by, and its sequence number.
    peer_cid: Vec<u8>,
    peer_cid_sequence: u64,
    /// The source connection ID of the client's first packet, which its
    /// transport parameters must repeat.
    client_initial_scid: Vec<u8>,

    local: Limits,
    peer: Limits,
    peer_parameters_read: bool,

    /// Until the client's address is validated, at most three times what
    /// it sent may be sent to it.
    validated: bool,
    bytes_received: u64,
    bytes_sent: u64,

    idle_timeout: u64,
    last_activity: u64,
    /// When the handshake must be complete.
    handshake_until: u64,
    close: Option<Close>,
    close_pending: bool,
    close_sent_at: Option<u64>,

    streams: BTreeMap<u64, Stream>,
    /// Streams with data to send, in turn.
    send_queue: VecDeque<u64>,
    /// Streams with control frames to send.
    control_queue: VecDeque<u64>,
    /// How many streams of each kind the client has opened, and may.
    remote_bidi_opened: u64,
    remote_uni_opened: u64,
    remote_bidi_max: u64,
    remote_uni_max: u64,
    remote_bidi_closed: u64,
    remote_uni_closed: u64,
    max_streams_bidi_pending: bool,
    max_streams_uni_pending: bool,
    local_uni_opened: u64,

    /// Connection-level flow control: what the peer may send and has
    /// sent, what the application has consumed, and the same outbound.
    local_max_data: u64,
    data_received: u64,
    data_consumed: u64,
    max_data_pending: bool,
    peer_max_data: u64,
    data_sent: u64,

    handshake_done_pending: bool,
    path_response: Option<[u8; 8]>,
    retire_pending: Option<u64>,

    events: VecDeque<Event>,
    scratch: Vec<u8>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("state", &self.state)
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

/// A transport error: the code to close the connection with.
type Violation = (u64, &'static str);

fn stream_is_bidi(id: u64) -> bool {
    id & 2 == 0
}

fn stream_is_clients(id: u64) -> bool {
    id & 1 == 0
}

impl Connection {
    /// A connection for a client whose first Initial packet carried
    /// `original_dcid` as destination and `client_scid` as source
    /// connection ID. `local_cid` is the ID this server answers with: it
    /// should be random. `tls` must offer an ALPN protocol and support
    /// TLS 1.3.
    ///
    /// # Errors
    /// If `tls` cannot be used for QUIC.
    pub fn accept(
        tls: Arc<rustls::ServerConfig>,
        limits: Limits,
        original_dcid: &[u8],
        client_scid: &[u8],
        local_cid: [u8; CID_LEN],
        now: u64,
    ) -> Result<Connection, rustls::Error> {
        let parameters = params::encode_server(&limits, original_dcid, &local_cid);
        let tls = rustls::quic::ServerConnection::new(tls, Version::V1, parameters)?;
        let (rx, tx) = keys::initial(original_dcid).ok_or(rustls::Error::General(
            "the cryptography provider lacks QUIC support".into(),
        ))?;
        let mut spaces = Spaces {
            initial: Space::new(),
            handshake: Space::new(),
            app: Space::new(),
        };
        spaces.initial.rx = Some(rx);
        spaces.initial.tx = Some(tx);
        Ok(Connection {
            tls,
            waiting: None,
            mark: None,
            state: State::Handshaking,
            spaces,
            recovery: Recovery::new(),
            write_level: SpaceId::Initial,
            secrets: None,
            next_keys: None,
            key_phase: false,
            local_cid,
            peer_cid: client_scid.to_vec(),
            peer_cid_sequence: 0,
            client_initial_scid: client_scid.to_vec(),
            local: limits,
            peer: Limits::default(),
            peer_parameters_read: false,
            validated: false,
            bytes_received: 0,
            bytes_sent: 0,
            idle_timeout: limits.max_idle_timeout * 1000,
            last_activity: now,
            handshake_until: u64::MAX,
            close: None,
            close_pending: false,
            close_sent_at: None,
            streams: BTreeMap::new(),
            send_queue: VecDeque::new(),
            control_queue: VecDeque::new(),
            remote_bidi_opened: 0,
            remote_uni_opened: 0,
            remote_bidi_max: limits.initial_max_streams_bidi,
            remote_uni_max: limits.initial_max_streams_uni,
            remote_bidi_closed: 0,
            remote_uni_closed: 0,
            max_streams_bidi_pending: false,
            max_streams_uni_pending: false,
            local_uni_opened: 0,
            local_max_data: limits.initial_max_data,
            data_received: 0,
            data_consumed: 0,
            max_data_pending: false,
            peer_max_data: 0,
            data_sent: 0,
            handshake_done_pending: false,
            path_response: None,
            retire_pending: None,
            events: VecDeque::new(),
            scratch: Vec::new(),
        })
    }

    /// As [`accept`](Self::accept), with the settings that `choose` picks
    /// once it has seen the client's hello. `tls` is not used then, but
    /// must be fit to be.
    ///
    /// # Errors
    /// If `tls` cannot be used for QUIC.
    pub fn accept_choosing(
        (tls, choose): (Arc<rustls::ServerConfig>, Choose),
        limits: Limits,
        original_dcid: &[u8],
        client_scid: &[u8],
        local_cid: [u8; CID_LEN],
        now: u64,
    ) -> Result<Connection, rustls::Error> {
        let mut connection =
            Connection::accept(tls, limits, original_dcid, client_scid, local_cid, now)?;
        connection.waiting = Some(Waiting {
            choose,
            parameters: params::encode_server(&limits, original_dcid, &local_cid),
            hello: Vec::new(),
        });
        Ok(connection)
    }

    /// Forget the client if its handshake is not complete at `until`, in
    /// microseconds like every time here. Without this it may take as long
    /// as an idle connection may live.
    pub fn handshake_until(&mut self, until: u64) {
        self.handshake_until = until;
    }

    /// When the connection ends by itself.
    fn idle_until(&self) -> u64 {
        let idle = self.last_activity + self.idle_timeout.max(1);
        if self.state == State::Handshaking {
            idle.min(self.handshake_until)
        } else {
            idle
        }
    }

    /// The TLS side of the connection, for what its handshake settled.
    #[must_use]
    pub fn tls(&self) -> &rustls::CommonState {
        &self.tls
    }

    /// What came with the settings that were chosen for the connection.
    #[must_use]
    pub fn mark(&self) -> &Mark {
        &self.mark
    }

    /// The connection ID this server chose.
    #[must_use]
    pub fn local_cid(&self) -> &[u8; CID_LEN] {
        &self.local_cid
    }

    /// Whether the handshake has completed and the connection is open.
    #[must_use]
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// Whether the connection is over and can be dropped.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Whether the connection is closing or closed: streams are gone.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        !matches!(self.state, State::Handshaking | State::Established)
    }

    /// The protocol agreed with ALPN, once the handshake has got that far.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// The host name the client asked for with SNI, if it sent one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.tls.server_name()
    }

    /// The next thing the application should know about.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    // ----- Closing -----

    /// Close the connection with an application error code.
    pub fn close(&mut self, now: u64, code: u64, reason: &[u8]) {
        self.close_with(now, code, true, reason);
    }

    fn close_with(&mut self, now: u64, code: u64, application: bool, reason: &[u8]) {
        if self.is_closing() {
            return;
        }
        self.state = State::Closing(now + 3 * self.recovery.pto(MAX_ACK_DELAY));
        self.close = Some(Close {
            code,
            application,
            reason: reason.to_vec(),
        });
        self.close_pending = true;
        self.forget_streams();
        self.events
            .push_back(Event::Closed(Closed::Locally { code, application }));
    }

    fn violation(&mut self, now: u64, (code, reason): Violation) {
        self.close_with(now, code, false, reason.as_bytes());
    }

    fn forget_streams(&mut self) {
        self.streams.clear();
        self.send_queue.clear();
        self.control_queue.clear();
    }

    // ----- Timers -----

    /// When [`on_timeout`](Self::on_timeout) must be called, if ever.
    #[must_use]
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Closed => return None,
            State::Closing(until) | State::Draining(until) => return Some(until),
            State::Handshaking | State::Established => {}
        }
        let mut deadline = self.idle_until();
        if let Some(loss) = self.loss_timer() {
            deadline = deadline.min(loss.1);
        }
        if let Some(ack) = self.spaces.app.ack_deadline {
            deadline = deadline.min(ack);
        }
        Some(deadline)
    }

    /// The space whose loss or probe timer fires first, and when.
    fn loss_timer(&self) -> Option<(SpaceId, u64, bool)> {
        let earliest_loss = SPACES
            .into_iter()
            .filter_map(|id| Some((id, self.spaces.peek(id).loss_time?, false)))
            .min_by_key(|&(_, time, _)| time);
        if earliest_loss.is_some() {
            return earliest_loss;
        }
        // No probe while the amplification limit forbids sending: a
        // datagram from the client re-arms the timer.
        if !self.validated && self.amplification_budget() < MAX_DATAGRAM {
            return None;
        }
        SPACES
            .into_iter()
            .filter(|&id| !self.spaces.peek(id).sent.is_empty())
            // 1-RTT probes wait for the handshake to finish.
            .filter(|&id| id != SpaceId::App || self.state == State::Established)
            .map(|id| {
                let ack_delay = if id == SpaceId::App {
                    self.peer.max_ack_delay * 1000
                } else {
                    0
                };
                let timeout = self.recovery.pto_backed_off(ack_delay);
                (id, self.spaces.peek(id).last_eliciting_sent + timeout, true)
            })
            .min_by_key(|&(_, time, _)| time)
    }

    /// Act on the timers that have expired by `now`.
    pub fn on_timeout(&mut self, now: u64) {
        match self.state {
            State::Closed => return,
            State::Closing(until) | State::Draining(until) => {
                if now >= until {
                    self.state = State::Closed;
                }
                return;
            }
            State::Handshaking | State::Established => {}
        }
        if now >= self.idle_until() {
            self.state = State::Closed;
            self.forget_streams();
            self.events.push_back(Event::Closed(Closed::TimedOut));
            return;
        }
        let Some((id, time, is_probe)) = self.loss_timer() else {
            return;
        };
        if now < time {
            return;
        }
        if !is_probe {
            self.detect_lost(now, id);
            return;
        }
        // A probe timeout: nothing is declared lost, but something must
        // be sent to draw an acknowledgement. Offer the oldest
        // unacknowledged data again.
        self.recovery.pto_count += 1;
        let space = self.spaces.get(id);
        space.probes = 1;
        let frames = space
            .sent
            .front()
            .map(|sent| sent.frames.clone())
            .unwrap_or_default();
        for frame in frames {
            if matches!(frame, SentFrame::Crypto { .. } | SentFrame::Stream { .. }) {
                self.on_frame_lost(id, frame);
            }
        }
    }

    // ----- Receiving -----

    /// Process a datagram from the client. Its bytes are decrypted in
    /// place.
    pub fn receive(&mut self, now: u64, datagram: &mut [u8]) {
        if self.state == State::Closed {
            return;
        }
        self.bytes_received += datagram.len() as u64;
        let mut rest = datagram;
        while !rest.is_empty() {
            let Ok(header) = packet::parse(rest, CID_LEN) else {
                break;
            };
            let (kind, len, pn_offset) = (header.kind, header.len, header.pn_offset());
            let Some((packet, after)) = rest.split_at_mut_checked(len) else {
                break;
            };
            rest = after;
            self.receive_packet(now, kind, packet, pn_offset);
        }
    }

    fn receive_packet(&mut self, now: u64, kind: Kind, packet: &mut [u8], pn_offset: usize) {
        let id = match kind {
            Kind::Initial => SpaceId::Initial,
            Kind::Handshake => SpaceId::Handshake,
            Kind::Short => SpaceId::App,
            Kind::ZeroRtt | Kind::Retry => return,
        };
        // 1-RTT packets cannot be trusted before the client has proved
        // itself by finishing the handshake.
        if id == SpaceId::App && self.state == State::Handshaking {
            return;
        }
        let space = self.spaces.peek(id);
        let Some(keys) = space.rx.as_ref() else {
            return;
        };
        let update = match (&self.next_keys, id) {
            (Some(next), SpaceId::App) => Some((next.remote.as_ref(), self.key_phase)),
            _ => None,
        };
        let largest = space.received.largest();
        let Ok(opened) = packet::open(packet, pn_offset, id != SpaceId::App, keys, largest, update)
        else {
            return;
        };
        let number = opened.packet_number;
        if space.received.contains_or_forgotten(number) {
            return;
        }
        if id == SpaceId::App && opened.key_phase != self.key_phase {
            self.update_keys();
        }
        match self.state {
            State::Draining(_) | State::Closed => return,
            State::Closing(_) => {
                // Remind a peer that keeps sending, but not for each
                // packet.
                if self
                    .close_sent_at
                    .is_none_or(|at| now >= at + CLOSE_INTERVAL)
                {
                    self.close_pending = true;
                }
                return;
            }
            State::Handshaking | State::Established => {}
        }
        if id == SpaceId::Handshake && !self.validated {
            // Only the real client can produce a Handshake packet: its
            // address is good, and Initial packets are finished with.
            self.validated = true;
            self.discard_space(SpaceId::Initial);
        }
        self.last_activity = now;

        let payload = packet.get(opened.payload).unwrap_or(&[]);
        let eliciting = match self.receive_frames(now, id, payload) {
            Ok(eliciting) => eliciting,
            Err(violation) => {
                self.violation(now, violation);
                return;
            }
        };
        if self.is_closing() {
            return;
        }
        let space = self.spaces.get(id);
        let out_of_order = space.received.largest().is_some_and(|l| number < l);
        if space.received.largest().is_none_or(|l| number > l) {
            space.largest_received_at = now;
        }
        space.received.insert(number);
        if eliciting {
            space.unacked += 1;
            // Handshake packets are acknowledged at once; so is every
            // second 1-RTT packet, and anything out of order.
            let immediate = id != SpaceId::App || space.unacked >= 2 || out_of_order;
            let deadline = if immediate { now } else { now + MAX_ACK_DELAY };
            space.ack_deadline = Some(space.ack_deadline.map_or(deadline, |d| d.min(deadline)));
        }
    }

    /// Switch to the next 1-RTT keys: the peer has.
    fn update_keys(&mut self) {
        let (Some(next), Some(secrets)) = (self.next_keys.take(), self.secrets.as_mut()) else {
            return;
        };
        if let Some(rx) = self.spaces.app.rx.as_mut() {
            rx.packet = next.remote;
        }
        if let Some(tx) = self.spaces.app.tx.as_mut() {
            tx.packet = next.local;
        }
        self.key_phase = !self.key_phase;
        self.next_keys = Some(secrets.next_packet_keys());
    }

    /// Process the frames of one packet. Returns whether any of them
    /// obliges an acknowledgement.
    fn receive_frames(
        &mut self,
        now: u64,
        id: SpaceId,
        mut payload: &[u8],
    ) -> Result<bool, Violation> {
        if payload.is_empty() {
            return Err((error::PROTOCOL_VIOLATION, "empty packet"));
        }
        let mut eliciting = false;
        while !payload.is_empty() {
            let frame = frame::read(&mut payload)
                .map_err(|_| (error::FRAME_ENCODING_ERROR, "malformed frame"))?;
            eliciting |= frame.is_ack_eliciting();
            let handshake_frame = matches!(
                frame,
                Frame::Padding
                    | Frame::Ping
                    | Frame::Ack { .. }
                    | Frame::Crypto { .. }
                    | Frame::ConnectionClose {
                        application: false,
                        ..
                    }
            );
            if id != SpaceId::App && !handshake_frame {
                return Err((error::PROTOCOL_VIOLATION, "frame not allowed here"));
            }
            match frame {
                Frame::Padding | Frame::Ping | Frame::Blocked => {}
                Frame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                    ..
                } => self.on_ack(now, id, largest, delay, first_range, ranges)?,
                Frame::Crypto { offset, data } => self.on_crypto(id, offset, data)?,
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => self.on_stream(id, offset, data, fin)?,
                Frame::ResetStream {
                    id,
                    code,
                    final_size,
                } => self.on_reset_stream(id, code, final_size)?,
                Frame::StopSending { id, code } => self.on_stop_sending(id, code)?,
                Frame::MaxData(limit) => {
                    if limit > self.peer_max_data {
                        self.peer_max_data = limit;
                        self.requeue_blocked_streams();
                    }
                }
                Frame::MaxStreamData { id, limit } => {
                    if let Some(stream) = self.peer_stream(id, false)? {
                        if let Some(send) = stream.send.as_mut() {
                            if limit > send.max {
                                send.max = limit;
                                self.queue_stream(id);
                            }
                        }
                    }
                }
                Frame::MaxStreams {
                    bidirectional,
                    limit,
                } => {
                    if limit > 1 << 60 {
                        return Err((error::FRAME_ENCODING_ERROR, "stream limit too large"));
                    }
                    if !bidirectional {
                        self.peer.initial_max_streams_uni =
                            self.peer.initial_max_streams_uni.max(limit);
                    }
                }
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    id: cid,
                    ..
                } => {
                    if retire_prior_to > sequence || self.peer_cid.is_empty() {
                        return Err((error::PROTOCOL_VIOLATION, "invalid NEW_CONNECTION_ID"));
                    }
                    // One ID is all this server uses. It moves on only
                    // when the client retires the one in use.
                    if retire_prior_to > self.peer_cid_sequence && sequence >= retire_prior_to {
                        self.retire_pending = Some(self.peer_cid_sequence);
                        self.peer_cid = cid.to_vec();
                        self.peer_cid_sequence = sequence;
                    }
                }
                Frame::RetireConnectionId(sequence) => {
                    if sequence > 0 {
                        return Err((error::PROTOCOL_VIOLATION, "retired an unissued ID"));
                    }
                }
                Frame::PathChallenge(data) => self.path_response = Some(data),
                // Never asked for: this server does not migrate.
                Frame::PathResponse(_) => {}
                Frame::ConnectionClose {
                    code, application, ..
                } => {
                    self.state = State::Draining(now + 3 * self.recovery.pto(MAX_ACK_DELAY));
                    self.forget_streams();
                    self.events
                        .push_back(Event::Closed(Closed::ByPeer { code, application }));
                    return Ok(false);
                }
                Frame::NewToken | Frame::HandshakeDone => {
                    return Err((error::PROTOCOL_VIOLATION, "frame only a server sends"));
                }
            }
        }
        Ok(eliciting)
    }

    // ----- The handshake -----

    fn on_crypto(&mut self, id: SpaceId, offset: u64, data: &[u8]) -> Result<(), Violation> {
        let space = self.spaces.get(id);
        let limit = space.crypto_recv.consumed() + CRYPTO_BUFFER;
        space
            .crypto_recv
            .insert(offset, data, false, limit)
            .map_err(|_| (error::CRYPTO_BUFFER_EXCEEDED, "too much handshake data"))?;
        if !space.crypto_recv.has_ready() {
            return Ok(());
        }
        let mut bytes = std::mem::take(&mut self.scratch);
        bytes.clear();
        space.crypto_recv.read(&mut bytes);
        let mut name = None;
        if let Some(mut waiting) = self.waiting.take() {
            waiting.hello.extend_from_slice(&bytes);
            let refused = |alert| (error::CRYPTO_ERROR + u64::from(alert), "no TLS settings");
            let Some(chosen) = (waiting.choose)(&waiting.hello).map_err(refused)? else {
                self.waiting = Some(waiting);
                self.scratch = bytes;
                return Ok(());
            };
            let Waiting {
                parameters, hello, ..
            } = waiting;
            self.tls = rustls::quic::ServerConnection::new(chosen.tls, Version::V1, parameters)
                .map_err(|_| refused(INTERNAL_ERROR))?;
            (self.mark, name, bytes) = (chosen.mark, Some(chosen.server_name), hello);
        }
        let level = match id {
            SpaceId::Initial => TlsSpace::Initial,
            SpaceId::Handshake => TlsSpace::Handshake,
            SpaceId::App => TlsSpace::ApplicationData,
        };
        let result = self.tls.read_hs_in_space(&bytes, level);
        self.scratch = bytes;
        if result.is_err() {
            let alert = self.tls.alert().map_or(INTERNAL_ERROR, u8::from);
            return Err((
                error::CRYPTO_ERROR + u64::from(alert),
                "TLS handshake failed",
            ));
        }
        // Both are read from the same message. If two readers ever
        // disagreed, a client could get past what its host asks for.
        if name.is_some_and(|name| name.as_deref() != self.tls.server_name()) {
            let code = error::CRYPTO_ERROR + u64::from(INTERNAL_ERROR);
            return Err((code, "TLS settings for another name"));
        }
        if !self.peer_parameters_read {
            if let Some(encoded) = self.tls.quic_transport_parameters() {
                self.peer = params::decode_client(encoded, &self.client_initial_scid)
                    .map_err(|_| (error::TRANSPORT_PARAMETER_ERROR, "bad transport parameters"))?;
                self.peer_parameters_read = true;
                self.peer_max_data = self.peer.initial_max_data;
                if self.peer.max_idle_timeout != 0 {
                    self.idle_timeout = self.idle_timeout.min(self.peer.max_idle_timeout * 1000);
                }
            }
        }
        self.pump_tls();
        Ok(())
    }

    /// Collect what TLS wants sent, and the keys it has ready.
    fn pump_tls(&mut self) {
        loop {
            let mut bytes = std::mem::take(&mut self.scratch);
            bytes.clear();
            let change = self.tls.write_hs(&mut bytes);
            let wrote = !bytes.is_empty();
            // What was written belongs to the level before any change.
            self.spaces.get(self.write_level).crypto_send.write(&bytes);
            self.scratch = bytes;
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.spaces.handshake.rx = Some(keys.remote.into());
                    self.spaces.handshake.tx = Some(keys.local.into());
                    self.write_level = SpaceId::Handshake;
                }
                Some(KeyChange::OneRtt { keys, mut next }) => {
                    self.spaces.app.rx = Some(keys.remote.into());
                    self.spaces.app.tx = Some(keys.local.into());
                    self.write_level = SpaceId::App;
                    self.next_keys = Some(next.next_packet_keys());
                    self.secrets = Some(next);
                }
                None if !wrote => break,
                None => {}
            }
        }
        if self.state == State::Handshaking && !self.tls.is_handshaking() {
            self.state = State::Established;
            // For a server the handshake is confirmed the moment it
            // completes: Handshake packets are finished with.
            self.discard_space(SpaceId::Handshake);
            self.handshake_done_pending = true;
            self.events.push_back(Event::Established);
        }
    }

    /// Drop a packet number space: its keys, and everything in flight.
    fn discard_space(&mut self, id: SpaceId) {
        let space = self.spaces.get(id);
        for sent in space.sent.drain(..) {
            self.recovery.on_discarded(sent.size);
        }
        *space = Space::new();
        self.recovery.pto_count = 0;
    }

    // ----- Acknowledgements and loss -----

    fn on_ack(
        &mut self,
        now: u64,
        id: SpaceId,
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: &[u8],
    ) -> Result<(), Violation> {
        let malformed = (error::FRAME_ENCODING_ERROR, "malformed ACK");
        let space = self.spaces.get(id);
        if largest >= space.next_number {
            return Err((error::PROTOCOL_VIOLATION, "acknowledged an unsent packet"));
        }
        let mut acked_ranges = [(0u64, 0u64); ACK_RANGES];
        let mut count = 0;
        for range in AckRanges::new(largest, first_range, ranges).ok_or(malformed)? {
            let range = range.map_err(|_| malformed)?;
            if let Some(slot) = acked_ranges.get_mut(count) {
                *slot = range;
                count += 1;
            }
        }
        let acked_ranges = acked_ranges.get(..count).unwrap_or(&[]);

        let mut newly_acked: Vec<Sent> = Vec::new();
        space.sent.retain_mut(|sent| {
            let acked = acked_ranges
                .iter()
                .any(|&(smallest, largest)| (smallest..=largest).contains(&sent.number));
            if acked {
                newly_acked.push(Sent {
                    number: sent.number,
                    time: sent.time,
                    size: sent.size,
                    frames: std::mem::take(&mut sent.frames),
                });
            }
            !acked
        });
        if newly_acked.is_empty() {
            return Ok(());
        }
        space.largest_acked = Some(space.largest_acked.map_or(largest, |l| l.max(largest)));
        // The round trip is measured on the largest packet, if this frame
        // is the first to acknowledge it.
        if let Some(sent) = newly_acked.iter().find(|sent| sent.number == largest) {
            let ack_delay = if id == SpaceId::App {
                (delay << self.peer.ack_delay_exponent.min(20)).min(self.peer.max_ack_delay * 1000)
            } else {
                0
            };
            self.recovery
                .on_rtt_sample(now.saturating_sub(sent.time), ack_delay);
        }
        self.recovery.pto_count = 0;
        for sent in newly_acked {
            self.recovery.on_acked(sent.size, sent.time);
            for frame in sent.frames {
                self.on_frame_acked(id, frame);
            }
        }
        self.detect_lost(now, id);
        Ok(())
    }

    /// Declare lost what was sent long enough before the largest
    /// acknowledged packet, by count or by time.
    fn detect_lost(&mut self, now: u64, id: SpaceId) {
        let loss_delay = self.recovery.loss_delay();
        let space = self.spaces.get(id);
        space.loss_time = None;
        let Some(largest_acked) = space.largest_acked else {
            return;
        };
        let mut lost: Vec<Sent> = Vec::new();
        let mut loss_time: Option<u64> = None;
        space.sent.retain_mut(|sent| {
            if sent.number > largest_acked {
                return true;
            }
            let is_lost =
                sent.time + loss_delay <= now || sent.number + PACKET_THRESHOLD <= largest_acked;
            if is_lost {
                lost.push(Sent {
                    number: sent.number,
                    time: sent.time,
                    size: sent.size,
                    frames: std::mem::take(&mut sent.frames),
                });
            } else {
                let at = sent.time + loss_delay;
                loss_time = Some(loss_time.map_or(at, |t| t.min(at)));
            }
            !is_lost
        });
        space.loss_time = loss_time;
        for sent in lost {
            self.recovery.on_lost(sent.size, sent.time, now);
            for frame in sent.frames {
                self.on_frame_lost(id, frame);
            }
        }
    }

    fn on_frame_acked(&mut self, id: SpaceId, frame: SentFrame) {
        match frame {
            SentFrame::Crypto { offset, len } => {
                self.spaces.get(id).crypto_send.on_acked(offset, len);
            }
            SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } => {
                let Some(send) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) else {
                    return;
                };
                send.buf.on_acked(offset, len);
                send.fin_acked |= fin;
                if send.wants_room && send.buf.buffered() <= SEND_BUFFER / 2 {
                    send.wants_room = false;
                    self.events.push_back(Event::Writable(id));
                }
                self.remove_if_done(id);
            }
            SentFrame::ResetStream(id) => {
                if let Some(send) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) {
                    send.reset_acked = true;
                }
                self.remove_if_done(id);
            }
            SentFrame::StopSending(_)
            | SentFrame::MaxData
            | SentFrame::MaxStreamData(_)
            | SentFrame::MaxStreams { .. }
            | SentFrame::HandshakeDone
            | SentFrame::RetireConnectionId(_) => {}
        }
    }

    fn on_frame_lost(&mut self, id: SpaceId, frame: SentFrame) {
        match frame {
            SentFrame::Crypto { offset, len } => {
                self.spaces.get(id).crypto_send.on_lost(offset, len);
            }
            SentFrame::Stream {
                id,
                offset,
                len,
                fin,
            } => {
                let Some(send) = self.streams.get_mut(&id).and_then(|s| s.send.as_mut()) else {
                    return;
                };
                send.buf.on_lost(offset, len);
                if fin && !send.fin_acked {
                    send.fin_sent = false;
                }
                self.queue_stream(id);
            }
            SentFrame::ResetStream(id) => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    if stream.send.as_ref().is_some_and(|s| !s.reset_acked) {
                        stream.reset_pending = true;
                        self.queue_control(id);
                    }
                }
            }
            SentFrame::StopSending(id) => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    // Pointless once the peer has finished the stream.
                    if let Some(recv) = stream.recv.as_ref().filter(|r| !r.buf.is_complete()) {
                        if recv.stopped && recv.reset.is_none() {
                            stream.stop_pending = Some(0);
                            self.queue_control(id);
                        }
                    }
                }
            }
            SentFrame::MaxData => self.max_data_pending = true,
            SentFrame::MaxStreamData(id) => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.max_data_pending = true;
                    self.queue_control(id);
                }
            }
            SentFrame::MaxStreams { bidirectional } => {
                if bidirectional {
                    self.max_streams_bidi_pending = true;
                } else {
                    self.max_streams_uni_pending = true;
                }
            }
            SentFrame::HandshakeDone => self.handshake_done_pending = true,
            SentFrame::RetireConnectionId(sequence) => self.retire_pending = Some(sequence),
        }
    }

    // ----- Streams, from the peer -----

    /// The stream a frame from the peer refers to, created if the frame
    /// opens it; `None` if the stream is already closed. `receiving` says
    /// which half the frame concerns.
    fn peer_stream(&mut self, id: u64, receiving: bool) -> Result<Option<&mut Stream>, Violation> {
        let bidi = stream_is_bidi(id);
        let index = id >> 2;
        if stream_is_clients(id) {
            if !bidi && !receiving {
                return Err((error::STREAM_STATE_ERROR, "stream is receive-only"));
            }
            let (opened, max) = if bidi {
                (&mut self.remote_bidi_opened, self.remote_bidi_max)
            } else {
                (&mut self.remote_uni_opened, self.remote_uni_max)
            };
            if index >= max {
                return Err((error::STREAM_LIMIT_ERROR, "too many streams"));
            }
            // Opening a stream opens every lower one of its kind.
            while *opened <= index {
                let new_id = (*opened << 2) | (id & 3);
                *opened += 1;
                let recv = RecvHalf {
                    max: if bidi {
                        self.local.initial_max_stream_data_bidi_remote
                    } else {
                        self.local.initial_max_stream_data_uni
                    },
                    ..RecvHalf::default()
                };
                let send = bidi.then(|| SendHalf {
                    max: self.peer.initial_max_stream_data_bidi_local,
                    ..SendHalf::default()
                });
                self.streams.insert(
                    new_id,
                    Stream {
                        recv: Some(recv),
                        send,
                        ..Stream::default()
                    },
                );
            }
        } else if bidi || receiving || index >= self.local_uni_opened {
            // This server opens only unidirectional streams, on which it
            // sends.
            return Err((error::STREAM_STATE_ERROR, "stream not open"));
        }
        Ok(self.streams.get_mut(&id))
    }

    /// Charge `growth` new bytes to the connection's receive window.
    fn charge_received(&mut self, growth: u64) -> Result<(), Violation> {
        self.data_received += growth;
        if self.data_received > self.local_max_data {
            return Err((error::FLOW_CONTROL_ERROR, "connection data limit exceeded"));
        }
        Ok(())
    }

    /// Return `bytes` to the connection's receive window.
    fn credit_consumed(&mut self, bytes: u64) {
        self.data_consumed += bytes;
        let window = self.local.initial_max_data;
        if self.local_max_data - self.data_consumed < window / 2 {
            self.local_max_data = self.data_consumed + window;
            self.max_data_pending = true;
        }
    }

    fn on_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<(), Violation> {
        let Some(recv) = self
            .peer_stream(id, true)?
            .and_then(|stream| stream.recv.as_mut())
        else {
            return Ok(());
        };
        if recv.reset.is_some() || recv.done {
            return Ok(());
        }
        let growth = recv
            .buf
            .insert(offset, data, fin, recv.max)
            .map_err(|error| match error {
                RecvError::FinalSize => (error::FINAL_SIZE_ERROR, "stream size changed"),
                RecvError::Limit => (error::FLOW_CONTROL_ERROR, "stream data limit exceeded"),
            })?;
        let mut credit = 0;
        let mut notify = false;
        if recv.stopped {
            // Unwanted: account for it and throw it away.
            recv.buf.discard();
            credit = recv.buf.highest() - recv.credited;
            recv.credited = recv.buf.highest();
            recv.done = recv.buf.final_size().is_some();
        } else if (recv.buf.has_ready() || recv.buf.is_finished()) && !recv.notified {
            recv.notified = true;
            notify = true;
        }
        self.charge_received(growth)?;
        if credit > 0 {
            self.credit_consumed(credit);
        }
        if notify {
            self.events.push_back(Event::Readable(id));
        }
        self.remove_if_done(id);
        Ok(())
    }

    fn on_reset_stream(&mut self, id: u64, code: u64, final_size: u64) -> Result<(), Violation> {
        let Some(recv) = self
            .peer_stream(id, true)?
            .and_then(|stream| stream.recv.as_mut())
        else {
            return Ok(());
        };
        if recv.reset.is_some() || recv.done {
            return Ok(());
        }
        let before = recv.buf.highest();
        if final_size > recv.max {
            return Err((error::FLOW_CONTROL_ERROR, "stream data limit exceeded"));
        }
        recv.buf
            .set_final_size(final_size)
            .map_err(|_| (error::FINAL_SIZE_ERROR, "stream size changed"))?;
        let growth = final_size - before;
        // Data already complete is still delivered; otherwise the reset
        // replaces whatever was buffered.
        let mut notify = false;
        let mut credit = 0;
        if !recv.buf.is_complete() || recv.stopped {
            recv.reset = Some(code);
            recv.buf.discard();
            credit = final_size - recv.credited;
            recv.credited = final_size;
            if recv.stopped {
                recv.done = true;
            } else if !recv.notified {
                recv.notified = true;
                notify = true;
            }
        }
        self.charge_received(growth)?;
        if credit > 0 {
            self.credit_consumed(credit);
        }
        if notify {
            self.events.push_back(Event::Readable(id));
        }
        self.remove_if_done(id);
        Ok(())
    }

    fn on_stop_sending(&mut self, id: u64, code: u64) -> Result<(), Violation> {
        let Some(stream) = self.peer_stream(id, false)? else {
            return Ok(());
        };
        let Some(send) = stream.send.as_mut() else {
            return Ok(());
        };
        if send.reset.is_some() || send.is_done() {
            return Ok(());
        }
        send.stopped = Some(code);
        send.reset = Some(code);
        stream.reset_pending = true;
        self.queue_control(id);
        self.events.push_back(Event::Stopped { id, code });
        Ok(())
    }

    // ----- Streams, from the application -----

    /// Open a stream this server sends on. `None` if the client's limit
    /// on such streams is reached, or the connection is not open.
    pub fn open_uni(&mut self) -> Option<u64> {
        if self.state != State::Established
            || self.local_uni_opened >= self.peer.initial_max_streams_uni
        {
            return None;
        }
        let id = (self.local_uni_opened << 2) | 3;
        self.local_uni_opened += 1;
        let send = SendHalf {
            max: self.peer.initial_max_stream_data_uni,
            ..SendHalf::default()
        };
        self.streams.insert(
            id,
            Stream {
                send: Some(send),
                ..Stream::default()
            },
        );
        Some(id)
    }

    /// Move what has arrived on a stream to the end of `out`. Returns how
    /// many bytes that was, and whether the stream has ended: after
    /// `true`, the stream cannot be read again.
    ///
    /// # Errors
    /// If there is no such stream to read, or the peer reset it.
    pub fn stream_read(
        &mut self,
        id: u64,
        out: &mut Vec<u8>,
    ) -> Result<(usize, bool), StreamError> {
        let stream = self.streams.get_mut(&id).ok_or(StreamError::Unknown)?;
        let recv = stream
            .recv
            .as_mut()
            .filter(|recv| !recv.done && !recv.stopped)
            .ok_or(StreamError::Unknown)?;
        recv.notified = false;
        if let Some(code) = recv.reset {
            recv.done = true;
            self.remove_if_done(id);
            return Err(StreamError::Reset(code));
        }
        let n = recv.buf.read(out);
        recv.credited += n as u64;
        let finished = recv.buf.is_finished();
        recv.done = finished;
        // Open the stream's window again once half of it is used.
        let window = recv.max - recv.buf.consumed();
        let full = if stream_is_bidi(id) {
            self.local.initial_max_stream_data_bidi_remote
        } else {
            self.local.initial_max_stream_data_uni
        };
        if !finished && recv.buf.final_size().is_none() && window < full / 2 {
            recv.max = recv.buf.consumed() + full;
            stream.max_data_pending = true;
            self.queue_control(id);
        }
        self.credit_consumed(n as u64);
        self.remove_if_done(id);
        Ok((n, finished))
    }

    /// How many bytes of a stream the peer has not acknowledged yet, those
    /// included that were not sent; none once the stream is gone.
    #[must_use]
    pub fn stream_unacknowledged(&self, id: u64) -> usize {
        self.streams
            .get(&id)
            .and_then(|stream| stream.send.as_ref())
            .map_or(0, |send| send.buf.buffered())
    }

    /// Queue bytes to send on a stream. Returns how many were accepted:
    /// fewer than offered when the stream's buffer is full, in which case
    /// [`Event::Writable`] says when to offer the rest.
    ///
    /// # Errors
    /// If there is no such stream to write, it is finished, or the peer
    /// stopped it.
    pub fn stream_write(&mut self, id: u64, data: &[u8]) -> Result<usize, StreamError> {
        let send = self.send_half(id)?;
        let room = SEND_BUFFER.saturating_sub(send.buf.buffered());
        let n = room.min(data.len());
        send.buf.write(data.get(..n).unwrap_or(&[]));
        send.wants_room = n < data.len();
        if n > 0 {
            self.queue_stream(id);
        }
        Ok(n)
    }

    /// End a stream: what was written is delivered, and nothing more can
    /// be.
    ///
    /// # Errors
    /// As for [`stream_write`](Self::stream_write).
    pub fn stream_finish(&mut self, id: u64) -> Result<(), StreamError> {
        self.send_half(id)?.fin = true;
        self.queue_stream(id);
        Ok(())
    }

    /// Abandon sending on a stream: what was written may not arrive.
    ///
    /// # Errors
    /// If there is no such stream to write.
    pub fn stream_reset(&mut self, id: u64, code: u64) -> Result<(), StreamError> {
        let stream = self.streams.get_mut(&id).ok_or(StreamError::Unknown)?;
        let send = stream.send.as_mut().ok_or(StreamError::Unknown)?;
        if send.reset.is_some() || send.is_done() {
            return Ok(());
        }
        send.reset = Some(code);
        send.buf.discard();
        stream.reset_pending = true;
        self.queue_control(id);
        Ok(())
    }

    /// Tell the peer to stop sending on a stream: what arrives from now
    /// on is discarded.
    ///
    /// # Errors
    /// If there is no such stream to read.
    pub fn stream_stop(&mut self, id: u64, code: u64) -> Result<(), StreamError> {
        let stream = self.streams.get_mut(&id).ok_or(StreamError::Unknown)?;
        let recv = stream.recv.as_mut().ok_or(StreamError::Unknown)?;
        if recv.done || recv.stopped {
            return Ok(());
        }
        recv.stopped = true;
        recv.buf.discard();
        let credit = recv.buf.highest() - recv.credited;
        recv.credited = recv.buf.highest();
        if recv.buf.final_size().is_some() || recv.reset.is_some() {
            // The peer has finished anyway: nothing to ask.
            recv.done = true;
        } else {
            stream.stop_pending = Some(code);
            self.queue_control(id);
        }
        self.credit_consumed(credit);
        self.remove_if_done(id);
        Ok(())
    }

    fn send_half(&mut self, id: u64) -> Result<&mut SendHalf, StreamError> {
        let send = self
            .streams
            .get_mut(&id)
            .and_then(|stream| stream.send.as_mut())
            .ok_or(StreamError::Unknown)?;
        if let Some(code) = send.stopped {
            return Err(StreamError::Stopped(code));
        }
        if send.fin || send.reset.is_some() {
            return Err(StreamError::Finished);
        }
        Ok(send)
    }

    fn queue_stream(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            if !stream.queued && stream.send.as_ref().is_some_and(SendHalf::has_pending) {
                stream.queued = true;
                self.send_queue.push_back(id);
            }
        }
    }

    fn queue_control(&mut self, id: u64) {
        if let Some(stream) = self.streams.get_mut(&id) {
            if !stream.control_queued {
                stream.control_queued = true;
                self.control_queue.push_back(id);
            }
        }
    }

    /// The connection's send window opened: every stream that was held
    /// back by it may go again.
    fn requeue_blocked_streams(&mut self) {
        for (&id, stream) in &mut self.streams {
            if !stream.queued && stream.send.as_ref().is_some_and(SendHalf::has_pending) {
                stream.queued = true;
                self.send_queue.push_back(id);
            }
        }
    }

    /// Forget a stream both of whose halves are finished, and let the
    /// client open another in its place.
    fn remove_if_done(&mut self, id: u64) {
        if !self.streams.get(&id).is_some_and(Stream::is_done) {
            return;
        }
        self.streams.remove(&id);
        if !stream_is_clients(id) {
            return;
        }
        let (closed, max, initial, pending) = if stream_is_bidi(id) {
            (
                &mut self.remote_bidi_closed,
                &mut self.remote_bidi_max,
                self.local.initial_max_streams_bidi,
                &mut self.max_streams_bidi_pending,
            )
        } else {
            (
                &mut self.remote_uni_closed,
                &mut self.remote_uni_max,
                self.local.initial_max_streams_uni,
                &mut self.max_streams_uni_pending,
            )
        };
        *closed += 1;
        // Raise the limit in steps, not for every stream.
        if *closed + initial >= *max + (initial / 4).max(1) {
            *max = *closed + initial;
            *pending = true;
        }
    }

    // ----- Sending -----

    /// How many more bytes may be sent to an unvalidated address.
    fn amplification_budget(&self) -> usize {
        (3 * self.bytes_received).saturating_sub(self.bytes_sent) as usize
    }

    /// Append the next datagram to send to `out`. Returns `false`, adding
    /// nothing, when there is nothing to send now.
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> bool {
        let start = out.len();
        let limit = if self.validated {
            MAX_DATAGRAM
        } else {
            self.amplification_budget().min(MAX_DATAGRAM)
        };
        match self.state {
            State::Closed | State::Draining(_) => return false,
            State::Closing(_) => {
                if std::mem::take(&mut self.close_pending) && limit >= MAX_DATAGRAM / 4 {
                    self.write_close(out);
                    self.close_sent_at = Some(now);
                }
            }
            State::Handshaking | State::Established => {
                // Before the address is validated only whole datagrams
                // are sent, so that padding never has to be cut short.
                if limit < MAX_DATAGRAM {
                    return false;
                }
                self.write_packets(now, out, start, limit);
            }
        }
        let sent = out.len() - start;
        self.bytes_sent += sent as u64;
        sent > 0
    }

    fn write_packets(&mut self, now: u64, out: &mut Vec<u8>, start: usize, limit: usize) {
        // A datagram with an ack-eliciting Initial packet must be padded
        // to full size. The padding goes in the Initial packet, unless a
        // Handshake packet follows it, which then carries the padding.
        let handshake_follows =
            self.spaces.handshake.tx.is_some() && self.wants_to_send(now, SpaceId::Handshake);
        let pad = if handshake_follows {
            Pad::UnlessRoom(self.overhead(SpaceId::Handshake) + 64)
        } else {
            Pad::Fill
        };
        let initial = self.build_packet(now, SpaceId::Initial, out, start, limit, pad, false);
        let must_pad = initial == Some((true, false));
        let pad = if must_pad { Pad::Fill } else { Pad::No };
        self.build_packet(now, SpaceId::Handshake, out, start, limit, pad, must_pad);
        if !must_pad {
            self.build_packet(now, SpaceId::App, out, start, limit, Pad::No, false);
        }
    }

    /// The bytes a packet in this space adds around its frames.
    fn overhead(&self, id: SpaceId) -> usize {
        let header = match id {
            SpaceId::Initial => 1 + 4 + 1 + self.peer_cid.len() + 1 + CID_LEN + 1 + 2,
            SpaceId::Handshake => 1 + 4 + 1 + self.peer_cid.len() + 1 + CID_LEN + 2,
            SpaceId::App => 1 + self.peer_cid.len(),
        };
        header + 4 + 16
    }

    fn app_data_pending(&self) -> bool {
        self.state == State::Established
            && (self.handshake_done_pending
                || self.path_response.is_some()
                || self.retire_pending.is_some()
                || self.max_data_pending
                || self.max_streams_bidi_pending
                || self.max_streams_uni_pending
                || !self.control_queue.is_empty()
                || !self.send_queue.is_empty())
    }

    fn wants_to_send(&self, now: u64, id: SpaceId) -> bool {
        let space = self.spaces.peek(id);
        space.ack_deadline.is_some_and(|deadline| deadline <= now)
            || space.probes > 0
            || ((space.crypto_pending() || (id == SpaceId::App && self.app_data_pending()))
                && self.recovery.can_send())
    }

    /// Write one packet for a space into the datagram that began at
    /// `start`, if the space has anything to send or `force` is set.
    /// Returns whether the packet was ack-eliciting and whether it was
    /// padded to fill the datagram.
    #[allow(clippy::too_many_arguments)]
    fn build_packet(
        &mut self,
        now: u64,
        id: SpaceId,
        out: &mut Vec<u8>,
        start: usize,
        limit: usize,
        pad: Pad,
        force: bool,
    ) -> Option<(bool, bool)> {
        if !force && !self.wants_to_send(now, id) {
            return None;
        }
        let room = (start + limit).saturating_sub(out.len());
        if room < self.overhead(id) + ACK_ROOM {
            return None;
        }
        // The keys are lent to this function, so that the rest of the
        // connection can be changed while the packet is written.
        let keys = self.spaces.get(id).tx.take()?;
        let packet_start = out.len();
        let building = match id {
            SpaceId::Initial => {
                packet::begin_long(out, Kind::Initial, &self.peer_cid, &self.local_cid)
            }
            SpaceId::Handshake => {
                packet::begin_long(out, Kind::Handshake, &self.peer_cid, &self.local_cid)
            }
            SpaceId::App => packet::begin_short(out, &self.peer_cid, self.key_phase),
        };
        let payload_start = out.len();
        // Where the frames must end for the tag to fit.
        let end = start + limit - 16;
        let mut frames: Vec<SentFrame> = Vec::new();

        let space = self.spaces.get(id);
        let acked = space.unacked > 0 || space.ack_deadline.is_some();
        if acked {
            let ranges = space.received.ranges();
            let ranges = ranges.get(..ranges.len().min(ACK_RANGES)).unwrap_or(&[]);
            let delay = now.saturating_sub(space.largest_received_at) >> 3;
            frame::write_ack(out, delay, ranges);
        }
        let frames_start = out.len();
        let may_send = space.probes > 0 || self.recovery.can_send();
        if may_send {
            while end.saturating_sub(out.len()) > CONTROL_ROOM {
                let max = end - out.len() - CONTROL_ROOM;
                let Some((offset, len)) = space.crypto_send.next_range(max, u64::MAX) else {
                    break;
                };
                let mut data = std::mem::take(&mut self.scratch);
                data.clear();
                space.crypto_send.copy_to(offset, len, &mut data);
                frame::write_crypto(out, offset, &data);
                self.scratch = data;
                frames.push(SentFrame::Crypto {
                    offset,
                    len: len as u64,
                });
            }
            if id == SpaceId::App && self.state == State::Established {
                self.write_app_frames(out, end, &mut frames);
            }
        }
        let space = self.spaces.get(id);
        // Everything after the ACK frame obliges an acknowledgement.
        let mut eliciting = out.len() > frames_start;
        if space.probes > 0 && !eliciting {
            out.push(frame::kind::PING);
            eliciting = true;
        }
        if out.len() == payload_start && !force {
            out.truncate(packet_start);
            space.tx = Some(keys);
            return None;
        }
        let padded = match pad {
            Pad::Fill => true,
            Pad::UnlessRoom(room) => eliciting && end.saturating_sub(out.len()) < room,
            Pad::No => false,
        } && (eliciting || force);
        if padded {
            out.resize(end.max(out.len()), 0);
        }
        // Header protection samples sixteen bytes that start four after
        // the packet number: a tiny payload is padded to reach.
        if out.len() < payload_start + 4 {
            out.resize(payload_start + 4, 0);
        }
        let number = space.next_number;
        space.next_number += 1;
        packet::finish(out, building, number, &keys);
        space.tx = Some(keys);
        if acked {
            space.unacked = 0;
            space.ack_deadline = None;
        }
        if eliciting {
            let size = (out.len() - packet_start) as u64;
            space.sent.push_back(Sent {
                number,
                time: now,
                size,
                frames,
            });
            space.last_eliciting_sent = now;
            space.probes = space.probes.saturating_sub(1);
            self.recovery.on_sent(size);
        }
        Some((eliciting, padded))
    }

    /// Write 1-RTT frames: control frames first, then stream data, each
    /// stream in turn.
    fn write_app_frames(&mut self, out: &mut Vec<u8>, end: usize, frames: &mut Vec<SentFrame>) {
        let room = |out: &Vec<u8>| end.saturating_sub(out.len());
        if self.handshake_done_pending && room(out) >= CONTROL_ROOM {
            self.handshake_done_pending = false;
            out.push(frame::kind::HANDSHAKE_DONE);
            frames.push(SentFrame::HandshakeDone);
        }
        if room(out) >= CONTROL_ROOM {
            if let Some(data) = self.path_response.take() {
                out.push(0x1b);
                out.extend_from_slice(&data);
            }
        }
        if room(out) >= CONTROL_ROOM {
            if let Some(sequence) = self.retire_pending.take() {
                frame::write_simple(out, frame::kind::RETIRE_CONNECTION_ID, &[sequence]);
                frames.push(SentFrame::RetireConnectionId(sequence));
            }
        }
        if self.max_data_pending && room(out) >= CONTROL_ROOM {
            self.max_data_pending = false;
            frame::write_simple(out, frame::kind::MAX_DATA, &[self.local_max_data]);
            frames.push(SentFrame::MaxData);
        }
        if self.max_streams_bidi_pending && room(out) >= CONTROL_ROOM {
            self.max_streams_bidi_pending = false;
            frame::write_simple(out, frame::kind::MAX_STREAMS_BIDI, &[self.remote_bidi_max]);
            frames.push(SentFrame::MaxStreams {
                bidirectional: true,
            });
        }
        if self.max_streams_uni_pending && room(out) >= CONTROL_ROOM {
            self.max_streams_uni_pending = false;
            frame::write_simple(out, frame::kind::MAX_STREAMS_UNI, &[self.remote_uni_max]);
            frames.push(SentFrame::MaxStreams {
                bidirectional: false,
            });
        }
        // Three frames at most per stream.
        while room(out) >= 3 * CONTROL_ROOM {
            let Some(id) = self.control_queue.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            stream.control_queued = false;
            if std::mem::take(&mut stream.reset_pending) {
                if let Some(send) = stream.send.as_mut() {
                    let code = send.reset.unwrap_or(0);
                    // The final size is what was sent, not what was
                    // written.
                    let final_size = send.buf.sent();
                    send.buf.discard();
                    frame::write_simple(out, frame::kind::RESET_STREAM, &[id, code, final_size]);
                    frames.push(SentFrame::ResetStream(id));
                }
            }
            if let Some(code) = stream.stop_pending.take() {
                frame::write_simple(out, frame::kind::STOP_SENDING, &[id, code]);
                frames.push(SentFrame::StopSending(id));
            }
            if std::mem::take(&mut stream.max_data_pending) {
                if let Some(recv) = stream.recv.as_ref().filter(|r| !r.done && !r.stopped) {
                    frame::write_simple(out, frame::kind::MAX_STREAM_DATA, &[id, recv.max]);
                    frames.push(SentFrame::MaxStreamData(id));
                }
            }
        }
        // Stream data. A stream that cannot send (flow control) leaves
        // the queue until its window opens.
        let mut turns = self.send_queue.len();
        while turns > 0 && room(out) > frame::STREAM_OVERHEAD + 1 {
            turns -= 1;
            let Some(id) = self.send_queue.pop_front() else {
                break;
            };
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            stream.queued = false;
            let Some(send) = stream.send.as_mut().filter(|send| send.reset.is_none()) else {
                continue;
            };
            // Fill the datagram to the last byte: datagrams of one size can
            // go to the kernel together.
            let max = room(out) - frame::stream_overhead(id, send.buf.next_offset());
            let fresh_from = send.buf.sent();
            let connection_window = self.peer_max_data - self.data_sent;
            let limit = send.max.min(fresh_from + connection_window);
            let range = send.buf.next_range(max, limit);
            self.data_sent += send.buf.sent() - fresh_from;
            let (offset, len) = range.unwrap_or((send.buf.sent(), 0));
            let fin = send.fin && !send.fin_sent && offset + len as u64 == send.buf.end();
            if range.is_none() && !fin {
                continue;
            }
            let mut data = std::mem::take(&mut self.scratch);
            data.clear();
            send.buf.copy_to(offset, len, &mut data);
            frame::write_stream(out, id, offset, &data, fin);
            self.scratch = data;
            send.fin_sent |= fin;
            frames.push(SentFrame::Stream {
                id,
                offset,
                len: len as u64,
                fin,
            });
            if send.has_pending() {
                stream.queued = true;
                self.send_queue.push_back(id);
            }
        }
    }

    /// Write CONNECTION_CLOSE at every level the client may be able to
    /// read.
    fn write_close(&mut self, out: &mut Vec<u8>) {
        let Some(close) = self.close.clone() else {
            return;
        };
        for id in SPACES {
            let Some(keys) = self.spaces.get(id).tx.take() else {
                continue;
            };
            let building = match id {
                SpaceId::Initial => {
                    packet::begin_long(out, Kind::Initial, &self.peer_cid, &self.local_cid)
                }
                SpaceId::Handshake => {
                    packet::begin_long(out, Kind::Handshake, &self.peer_cid, &self.local_cid)
                }
                SpaceId::App => packet::begin_short(out, &self.peer_cid, self.key_phase),
            };
            if id == SpaceId::App {
                frame::write_close(out, close.code, close.application, &close.reason);
            } else if close.application {
                // An application's code and reason must not travel in
                // handshake packets, which anyone on the path can read.
                frame::write_close(out, 0x0c, false, &[]);
            } else {
                frame::write_close(out, close.code, false, &close.reason);
            }
            let space = self.spaces.get(id);
            let number = space.next_number;
            space.next_number += 1;
            packet::finish(out, building, number, &keys);
            space.tx = Some(keys);
        }
    }
}
