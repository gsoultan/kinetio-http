//! The server side of one TLS 1.3 connection.

use std::sync::Arc;

use tachyon_crypto::aead::{ChaCha20Poly1305, TAG_LEN};
use tachyon_crypto::hash::{Hash, Sha256};
use tachyon_crypto::hmac::Hmac;
use tachyon_crypto::{constant_time_eq, hkdf, x25519};

use crate::config::ServerConfig;
use crate::wire::{with_len, Parser};

/// The alerts this implementation sends (RFC 8446, section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum AlertDescription {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    IllegalParameter = 47,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InternalError = 80,
    MissingExtension = 109,
    NoApplicationProtocol = 120,
}

/// Why a connection failed. It cannot be used afterwards, except to send
/// what [`ServerConnection::outgoing`] still holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The peer broke the protocol; this alert has been queued for it.
    Fatal(AlertDescription),
    /// The peer sent a fatal alert with this code.
    PeerAlert(u8),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Fatal(alert) => write!(f, "TLS error: {alert:?}"),
            Error::PeerAlert(code) => write!(f, "the peer sent TLS alert {code}"),
        }
    }
}

impl std::error::Error for Error {}

use AlertDescription as Alert;

mod content {
    pub(super) const CHANGE_CIPHER_SPEC: u8 = 20;
    pub(super) const ALERT: u8 = 21;
    pub(super) const HANDSHAKE: u8 = 22;
    pub(super) const APPLICATION_DATA: u8 = 23;
}

mod handshake {
    pub(super) const CLIENT_HELLO: u8 = 1;
    pub(super) const SERVER_HELLO: u8 = 2;
    pub(super) const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub(super) const CERTIFICATE: u8 = 11;
    pub(super) const CERTIFICATE_VERIFY: u8 = 15;
    pub(super) const FINISHED: u8 = 20;
    pub(super) const KEY_UPDATE: u8 = 24;
    pub(super) const MESSAGE_HASH: u8 = 254;
}

mod extension {
    pub(super) const SERVER_NAME: u16 = 0;
    pub(super) const SUPPORTED_GROUPS: u16 = 10;
    pub(super) const SIGNATURE_ALGORITHMS: u16 = 13;
    pub(super) const ALPN: u16 = 16;
    pub(super) const SUPPORTED_VERSIONS: u16 = 43;
    pub(super) const KEY_SHARE: u16 = 51;
    pub(super) const QUIC_TRANSPORT_PARAMETERS: u16 = 57;
}

const TLS13: u16 = 0x0304;
const CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const X25519: u16 = 0x001d;
const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

/// The most plaintext one record may carry.
const MAX_PLAINTEXT: usize = 1 << 14;
/// The most an encrypted record may carry: plaintext, type, padding, tag.
const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
const HEADER: usize = 5;
/// The largest handshake message accepted. A ClientHello with a
/// post-quantum key share is under two kilobytes.
const MAX_HANDSHAKE: usize = 1 << 15;
/// Records that carry nothing useful and are tolerated in a row before
/// the peer is cut off.
const MAX_IDLE_RECORDS: u32 = 32;

/// The ServerHello.random that marks a HelloRetryRequest: the SHA-256 of
/// "HelloRetryRequest".
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

type Secret = [u8; 32];

/// One direction's record protection.
struct Keys {
    secret: Secret,
    aead: ChaCha20Poly1305,
    iv: [u8; 12],
    sequence: u64,
}

impl Keys {
    fn new(secret: Secret) -> Keys {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 12];
        hkdf::expand_label::<Sha256>(&secret, b"key", &[], &mut key);
        hkdf::expand_label::<Sha256>(&secret, b"iv", &[], &mut iv);
        Keys {
            secret,
            aead: ChaCha20Poly1305::new(&key),
            iv,
            sequence: 0,
        }
    }

    /// The keys that follow these after a KeyUpdate.
    fn next(&self) -> Keys {
        let mut secret = [0u8; 32];
        hkdf::expand_label::<Sha256>(&self.secret, b"traffic upd", &[], &mut secret);
        Keys::new(secret)
    }

    /// The nonce for the next record, or `None` if the sequence number
    /// would repeat.
    fn nonce(&mut self) -> Option<[u8; 12]> {
        let sequence = self.sequence;
        self.sequence = sequence.checked_add(1)?;
        let mut nonce = self.iv;
        for (n, s) in nonce.iter_mut().skip(4).zip(sequence.to_be_bytes()) {
            *n ^= s;
        }
        Some(nonce)
    }
}

fn derive_secret(secret: &Secret, label: &[u8], transcript_hash: &[u8; 32]) -> Secret {
    let mut out = [0u8; 32];
    hkdf::expand_label::<Sha256>(secret, label, transcript_hash, &mut out);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for the first ClientHello.
    Start,
    /// A HelloRetryRequest was sent; waiting for the second ClientHello.
    Retry,
    /// Our flight is sent; waiting for the client's Finished.
    AwaitFinished,
    /// The handshake is complete.
    Connected,
    /// A fatal error ended the connection.
    Failed(Error),
}

/// The parts of a ClientHello the server acts on.
struct ClientHello<'a> {
    session_id: &'a [u8],
    offers_suite: bool,
    offers_tls13: bool,
    offers_group: bool,
    offers_signature: bool,
    /// Which of the extensions we require were present at all.
    has_groups: bool,
    has_signatures: bool,
    has_key_share: bool,
    key_share: Option<[u8; 32]>,
    alpn: Option<Parser<'a>>,
    server_name: Option<&'a str>,
    transport_parameters: Option<&'a [u8]>,
}

fn parse_client_hello(body: &[u8]) -> Option<ClientHello<'_>> {
    let mut p = Parser::new(body);
    let _legacy_version = p.u16()?;
    let _random = p.take(32)?;
    let session_id = p.vec8()?.rest();
    if session_id.len() > 32 {
        return None;
    }
    let mut suites = p.vec16()?;
    let mut offers_suite = false;
    while !suites.is_empty() {
        offers_suite |= suites.u16()? == CHACHA20_POLY1305_SHA256;
    }
    // TLS 1.3 has no compression: exactly the null method.
    if p.vec8()?.rest() != [0] {
        return None;
    }
    let mut hello = ClientHello {
        session_id,
        offers_suite,
        offers_tls13: false,
        offers_group: false,
        offers_signature: false,
        has_groups: false,
        has_signatures: false,
        has_key_share: false,
        key_share: None,
        alpn: None,
        server_name: None,
        transport_parameters: None,
    };
    let mut extensions = p.vec16()?;
    if !p.is_empty() {
        return None;
    }
    // Extensions must not repeat; the ones acted on are tracked here.
    let mut seen = 0u8;
    let mut first = |bit: u8| {
        let fresh = seen & (1 << bit) == 0;
        seen |= 1 << bit;
        fresh.then_some(())
    };
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let mut data = extensions.vec16()?;
        match kind {
            extension::SUPPORTED_VERSIONS => {
                first(0)?;
                let mut versions = data.vec8()?;
                while !versions.is_empty() {
                    hello.offers_tls13 |= versions.u16()? == TLS13;
                }
            }
            extension::SUPPORTED_GROUPS => {
                first(1)?;
                hello.has_groups = true;
                let mut groups = data.vec16()?;
                while !groups.is_empty() {
                    hello.offers_group |= groups.u16()? == X25519;
                }
            }
            extension::SIGNATURE_ALGORITHMS => {
                first(2)?;
                hello.has_signatures = true;
                let mut schemes = data.vec16()?;
                while !schemes.is_empty() {
                    hello.offers_signature |= schemes.u16()? == ECDSA_SECP256R1_SHA256;
                }
            }
            extension::KEY_SHARE => {
                first(3)?;
                hello.has_key_share = true;
                let mut shares = data.vec16()?;
                while !shares.is_empty() {
                    let group = shares.u16()?;
                    let key = shares.vec16()?.rest();
                    if group == X25519 && hello.key_share.is_none() {
                        hello.key_share = Some(key.try_into().ok()?);
                    }
                }
            }
            extension::ALPN => {
                first(4)?;
                let protocols = data.vec16()?;
                // Check the list is well formed before anything reads it.
                let mut check = protocols;
                if check.is_empty() {
                    return None;
                }
                while !check.is_empty() {
                    if check.vec8()?.is_empty() {
                        return None;
                    }
                }
                hello.alpn = Some(protocols);
            }
            extension::SERVER_NAME => {
                first(5)?;
                let mut names = data.vec16()?;
                while !names.is_empty() {
                    let name_type = names.u8()?;
                    let name = names.vec16()?.rest();
                    if name_type == 0 {
                        hello.server_name = Some(std::str::from_utf8(name).ok()?);
                    }
                }
            }
            extension::QUIC_TRANSPORT_PARAMETERS => {
                first(6)?;
                hello.transport_parameters = Some(data.rest());
                continue;
            }
            _ => continue,
        }
        if !data.is_empty() {
            return None;
        }
    }
    Some(hello)
}

/// The level of QUIC packet protection handshake bytes travel at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicLevel {
    /// Initial packets: the ClientHello and ServerHello.
    Initial,
    /// Handshake packets: everything else.
    Handshake,
}

/// A pair of traffic secrets: the client's and the server's.
#[derive(Clone, Copy)]
pub struct QuicSecrets {
    /// Protects what the client sends.
    pub client: [u8; 32],
    /// Protects what the server sends.
    pub server: [u8; 32],
}

impl std::fmt::Debug for QuicSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QuicSecrets")
    }
}

/// What differs when the handshake runs inside QUIC (RFC 9001): QUIC
/// carries the handshake messages and protects packets itself, so TLS
/// hands over bytes per level and the secrets, and writes no records.
#[derive(Default)]
struct Quic {
    /// Our transport parameters, sent in EncryptedExtensions.
    parameters: Vec<u8>,
    peer_parameters: Option<Vec<u8>>,
    initial: Vec<u8>,
    handshake: Vec<u8>,
    handshake_secrets: Option<QuicSecrets>,
    application_secrets: Option<QuicSecrets>,
}

/// The server side of one TLS 1.3 connection, free of I/O.
///
/// Feed bytes from the network to [`read_tls`](Self::read_tls); send what
/// accumulates in [`outgoing`](Self::outgoing); take decrypted data from
/// [`plaintext`](Self::plaintext); encrypt data to send with
/// [`write`](Self::write).
pub struct ServerConnection {
    config: Arc<ServerConfig>,
    state: State,
    /// Our share of the key exchange and the ServerHello's random bytes.
    ephemeral: [u8; 32],
    random: [u8; 32],
    transcript: Sha256,
    read: Option<Keys>,
    write: Option<Keys>,
    /// What the client's Finished must contain.
    expected_finished: [u8; 32],
    /// The client's application secret, installed after its Finished.
    client_application: Secret,
    /// Bytes received and not yet processed: at most one partial record.
    incoming: Vec<u8>,
    /// Handshake bytes received and not yet processed.
    handshake: Vec<u8>,
    outgoing: Vec<u8>,
    plaintext: Vec<u8>,
    alpn: Option<usize>,
    server_name: Option<String>,
    peer_closed: bool,
    close_sent: bool,
    idle_records: u32,
    quic: Option<Box<Quic>>,
}

impl std::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl ServerConnection {
    /// A connection that has received nothing yet.
    ///
    /// `ephemeral` and `random` must each be 32 fresh bytes from a
    /// cryptographically secure generator, such as
    /// `tachyon_crypto::random::fill`, and never reused: the connection's
    /// secrecy rests on `ephemeral`.
    #[must_use]
    pub fn new(config: Arc<ServerConfig>, ephemeral: [u8; 32], random: [u8; 32]) -> Self {
        ServerConnection {
            config,
            state: State::Start,
            ephemeral,
            random,
            transcript: Sha256::new(),
            read: None,
            write: None,
            expected_finished: [0; 32],
            client_application: [0; 32],
            incoming: Vec::new(),
            handshake: Vec::new(),
            outgoing: Vec::new(),
            plaintext: Vec::new(),
            alpn: None,
            server_name: None,
            peer_closed: false,
            close_sent: false,
            idle_records: 0,
            quic: None,
        }
    }

    /// A connection whose handshake runs inside QUIC. `parameters` are
    /// this endpoint's encoded transport parameters; the client's are
    /// available from [`quic_peer_parameters`](Self::quic_peer_parameters)
    /// once its ClientHello has been read. `ephemeral` and `random` are as
    /// for [`new`](Self::new).
    ///
    /// Such a connection is driven with
    /// [`read_handshake`](Self::read_handshake) and the `quic_*` methods
    /// only: it reads and writes no TLS records.
    #[must_use]
    pub fn new_quic(
        config: Arc<ServerConfig>,
        ephemeral: [u8; 32],
        random: [u8; 32],
        parameters: Vec<u8>,
    ) -> Self {
        let mut connection = ServerConnection::new(config, ephemeral, random);
        connection.quic = Some(Box::new(Quic {
            parameters,
            ..Quic::default()
        }));
        connection
    }

    /// Process handshake bytes that QUIC received, in order, at `level`.
    ///
    /// # Errors
    /// If the peer broke the protocol. QUIC closes the connection with
    /// the alert as its error code; nothing is queued here.
    pub fn read_handshake(&mut self, level: QuicLevel, data: &[u8]) -> Result<(), Error> {
        if let State::Failed(error) = self.state {
            return Err(error);
        }
        let expected = match self.state {
            State::Start | State::Retry => Some(QuicLevel::Initial),
            State::AwaitFinished => Some(QuicLevel::Handshake),
            _ => None,
        };
        let result = if self.quic.is_none() || expected != Some(level) || data.is_empty() {
            Err(Error::Fatal(Alert::UnexpectedMessage))
        } else {
            self.handshake_bytes(data)
        };
        result.map_err(|error| self.fail(error))
    }

    /// Handshake bytes for QUIC to send at `level`. The caller removes
    /// what it has taken.
    pub fn quic_outgoing(&mut self, level: QuicLevel) -> Option<&mut Vec<u8>> {
        let quic = self.quic.as_mut()?;
        Some(match level {
            QuicLevel::Initial => &mut quic.initial,
            QuicLevel::Handshake => &mut quic.handshake,
        })
    }

    /// The secrets for Handshake packets, once the ClientHello is read.
    #[must_use]
    pub fn quic_handshake_secrets(&self) -> Option<QuicSecrets> {
        self.quic.as_ref()?.handshake_secrets
    }

    /// The secrets for 1-RTT packets, available with the handshake
    /// secrets. Packets from the client under them must not be processed
    /// until the handshake is complete.
    #[must_use]
    pub fn quic_application_secrets(&self) -> Option<QuicSecrets> {
        self.quic.as_ref()?.application_secrets
    }

    /// The client's encoded transport parameters, once its ClientHello is
    /// read.
    #[must_use]
    pub fn quic_peer_parameters(&self) -> Option<&[u8]> {
        self.quic.as_ref()?.peer_parameters.as_deref()
    }

    /// Whether the handshake is still in progress.
    #[must_use]
    pub fn is_handshaking(&self) -> bool {
        matches!(
            self.state,
            State::Start | State::Retry | State::AwaitFinished
        )
    }

    /// The protocol agreed with ALPN, once the handshake has got that far.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.config.alpn.get(self.alpn?).map(Vec::as_slice)
    }

    /// The host name the client asked for with SNI, if it sent one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// Whether the peer has said it will send nothing more.
    #[must_use]
    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Bytes to send to the peer. The caller removes what it has sent.
    pub fn outgoing(&mut self) -> &mut Vec<u8> {
        &mut self.outgoing
    }

    /// Decrypted application data. The caller removes what it has used.
    pub fn plaintext(&mut self) -> &mut Vec<u8> {
        &mut self.plaintext
    }

    /// Process bytes received from the peer.
    ///
    /// # Errors
    /// If the peer broke the protocol or sent a fatal alert. An alert for
    /// the peer may be waiting in [`outgoing`](Self::outgoing); after
    /// sending it, close the connection.
    pub fn read_tls(&mut self, input: &[u8]) -> Result<(), Error> {
        if let State::Failed(error) = self.state {
            return Err(error);
        }
        let mut buf = std::mem::take(&mut self.incoming);
        buf.extend_from_slice(input);
        let result = self.process(&mut buf);
        self.incoming = buf;
        result.map_err(|error| self.fail(error))
    }

    /// Encrypt application data for the peer. Returns `false`, sending
    /// nothing, unless the handshake is complete and the connection is
    /// still open for writing.
    pub fn write(&mut self, data: &[u8]) -> bool {
        if self.state != State::Connected || self.close_sent {
            return false;
        }
        for chunk in data.chunks(MAX_PLAINTEXT) {
            if self.seal(content::APPLICATION_DATA, chunk).is_err() {
                self.fail(Error::Fatal(Alert::InternalError));
                return false;
            }
        }
        true
    }

    /// Tell the peer that nothing more will be sent. Idempotent.
    pub fn send_close_notify(&mut self) {
        if !self.close_sent && !matches!(self.state, State::Failed(_)) {
            self.send_alert(1, Alert::CloseNotify);
        }
    }

    /// Record a failure and queue the alert that reports it.
    fn fail(&mut self, error: Error) -> Error {
        if let State::Failed(first) = self.state {
            return first;
        }
        if let (Error::Fatal(alert), None) = (error, &self.quic) {
            self.send_alert(2, alert);
        }
        self.state = State::Failed(error);
        error
    }

    fn send_alert(&mut self, level: u8, alert: Alert) {
        if self.close_sent {
            return;
        }
        let body = [level, alert as u8];
        if self.write.is_some() {
            // If even this cannot be sealed there is nothing left to say.
            let _ = self.seal(content::ALERT, &body);
        } else {
            self.plain_record(content::ALERT, &body);
        }
        self.close_sent = true;
    }

    /// Append an unprotected record.
    fn plain_record(&mut self, kind: u8, body: &[u8]) {
        for chunk in body.chunks(MAX_PLAINTEXT) {
            // A chunk is at most 2^14 bytes, so its length fits.
            self.outgoing.extend_from_slice(&[kind, 3, 3]);
            self.outgoing
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            self.outgoing.extend_from_slice(chunk);
        }
    }

    /// Append one protected record carrying `body`, at most 2^14 bytes.
    fn seal(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        let internal = Error::Fatal(Alert::InternalError);
        let keys = self.write.as_mut().ok_or(internal)?;
        let nonce = keys.nonce().ok_or(internal)?;
        let length = (body.len() + 1 + TAG_LEN) as u16;
        let [hi, lo] = length.to_be_bytes();
        let header = [content::APPLICATION_DATA, 3, 3, hi, lo];
        self.outgoing.extend_from_slice(&header);
        let start = self.outgoing.len();
        self.outgoing.extend_from_slice(body);
        self.outgoing.push(kind);
        keys.aead.seal(&nonce, &header, &mut self.outgoing, start);
        Ok(())
    }

    /// Send handshake bytes, split across records as needed.
    fn send_handshake(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if let Some(quic) = &mut self.quic {
            let level = match quic.handshake_secrets {
                None => &mut quic.initial,
                Some(_) => &mut quic.handshake,
            };
            level.extend_from_slice(bytes);
            return Ok(());
        }
        if self.write.is_none() {
            self.plain_record(content::HANDSHAKE, bytes);
            return Ok(());
        }
        bytes
            .chunks(MAX_PLAINTEXT)
            .try_for_each(|chunk| self.seal(content::HANDSHAKE, chunk))
    }

    /// Consume every complete record in `buf`.
    fn process(&mut self, buf: &mut Vec<u8>) -> Result<(), Error> {
        let mut at = 0;
        while !self.peer_closed {
            let Some((&[kind, major, _, hi, lo], _)) = buf
                .get(at..)
                .and_then(|rest| rest.split_first_chunk::<HEADER>())
            else {
                break;
            };
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            // Checked before waiting for the body, so that garbage (or
            // HTTP sent to a TLS port) is refused at once.
            let known = matches!(
                kind,
                content::CHANGE_CIPHER_SPEC
                    | content::ALERT
                    | content::HANDSHAKE
                    | content::APPLICATION_DATA
            );
            if !known || major != 3 {
                return Err(Error::Fatal(Alert::UnexpectedMessage));
            }
            let limit = if self.read.is_some() {
                MAX_CIPHERTEXT
            } else {
                MAX_PLAINTEXT
            };
            if len > limit {
                return Err(Error::Fatal(Alert::RecordOverflow));
            }
            let Some(record) = buf.get_mut(at..at + HEADER + len) else {
                break;
            };
            at += HEADER + len;
            let (header, body) = record.split_at_mut(HEADER);
            self.record(kind, header, body)?;
        }
        buf.drain(..at.min(buf.len()));
        Ok(())
    }

    /// Handle one record.
    fn record(&mut self, kind: u8, header: &[u8], body: &mut [u8]) -> Result<(), Error> {
        let unexpected = Error::Fatal(Alert::UnexpectedMessage);
        // The compatibility ChangeCipherSpec a client may send once during
        // the handshake is dropped; anything else of that type is an error.
        if kind == content::CHANGE_CIPHER_SPEC {
            let allowed = matches!(self.state, State::Retry | State::AwaitFinished);
            if !allowed || body != [1] {
                return Err(unexpected);
            }
            return self.idle();
        }
        let Some(keys) = self.read.as_mut() else {
            return match kind {
                content::HANDSHAKE if !body.is_empty() => self.handshake_bytes(body),
                content::ALERT => self.alert(body),
                _ => Err(unexpected),
            };
        };
        // A client that gives up while reading our flight (OpenSSL does,
        // on a certificate it does not trust) has no handshake keys yet
        // and says so in the clear. Believing an unauthenticated alert
        // costs nothing here: it can only end a handshake that anyone
        // able to forge it could end by other means.
        if kind == content::ALERT && self.state == State::AwaitFinished {
            return self.alert(body);
        }
        if kind != content::APPLICATION_DATA {
            return Err(unexpected);
        }
        let nonce = keys.nonce().ok_or(Error::Fatal(Alert::InternalError))?;
        let inner = keys
            .aead
            .open(&nonce, header, body)
            .map_err(|_| Error::Fatal(Alert::BadRecordMac))?;
        // The real type is the last non-zero byte; zeros after it are
        // padding.
        let end = inner
            .iter()
            .rposition(|&byte| byte != 0)
            .ok_or(unexpected)?;
        let (data, kind) = inner.split_at(end);
        if data.len() > MAX_PLAINTEXT {
            return Err(Error::Fatal(Alert::RecordOverflow));
        }
        match kind.first() {
            Some(&content::HANDSHAKE) if !data.is_empty() => self.handshake_bytes(data),
            Some(&content::APPLICATION_DATA) if self.state == State::Connected => {
                if data.is_empty() {
                    return self.idle();
                }
                self.idle_records = 0;
                self.plaintext.extend_from_slice(data);
                Ok(())
            }
            Some(&content::ALERT) => self.alert(data),
            _ => Err(unexpected),
        }
    }

    /// Count a record that did nothing; too many in a row is abuse.
    fn idle(&mut self) -> Result<(), Error> {
        self.idle_records += 1;
        if self.idle_records > MAX_IDLE_RECORDS {
            return Err(Error::Fatal(Alert::UnexpectedMessage));
        }
        Ok(())
    }

    fn alert(&mut self, body: &[u8]) -> Result<(), Error> {
        match body {
            [_, 0] => {
                self.peer_closed = true;
                Ok(())
            }
            // user_canceled: a close_notify follows.
            [_, 90] => self.idle(),
            [_, code] => {
                // Nothing is sent in answer to a fatal alert.
                self.close_sent = true;
                Err(Error::PeerAlert(*code))
            }
            _ => Err(Error::Fatal(Alert::DecodeError)),
        }
    }

    /// Collect handshake bytes and handle each complete message.
    fn handshake_bytes(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut buf = std::mem::take(&mut self.handshake);
        buf.extend_from_slice(data);
        let mut at = 0;
        let result = loop {
            let Some((&[kind, l0, l1, l2], rest)) =
                buf.get(at..).and_then(|rest| rest.split_first_chunk::<4>())
            else {
                break Ok(());
            };
            let len = usize::from(l0) << 16 | usize::from(l1) << 8 | usize::from(l2);
            if len > MAX_HANDSHAKE {
                break Err(Error::Fatal(Alert::DecodeError));
            }
            let Some(body) = rest.get(..len) else {
                break Ok(());
            };
            let end = at + 4 + len;
            let message = buf.get(at..end).unwrap_or(&[]);
            // Every message handled here changes keys, and keys may only
            // change on a record boundary: nothing may follow it.
            if end != buf.len() {
                break Err(Error::Fatal(Alert::UnexpectedMessage));
            }
            if let Err(error) = self.message(kind, body, message) {
                break Err(error);
            }
            at = end;
        };
        buf.drain(..at.min(buf.len()));
        self.handshake = buf;
        result
    }

    fn message(&mut self, kind: u8, body: &[u8], message: &[u8]) -> Result<(), Error> {
        self.idle_records = 0;
        match (self.state, kind) {
            (State::Start | State::Retry, handshake::CLIENT_HELLO) => {
                self.client_hello(body, message)
            }
            (State::AwaitFinished, handshake::FINISHED) => self.client_finished(body),
            // QUIC updates keys itself; the TLS message is forbidden there.
            (State::Connected, handshake::KEY_UPDATE) if self.quic.is_none() => {
                self.key_update(body)
            }
            _ => Err(Error::Fatal(Alert::UnexpectedMessage)),
        }
    }

    fn client_hello(&mut self, body: &[u8], message: &[u8]) -> Result<(), Error> {
        let hello = parse_client_hello(body).ok_or(Error::Fatal(Alert::DecodeError))?;
        if !hello.offers_tls13 {
            return Err(Error::Fatal(Alert::ProtocolVersion));
        }
        if !(hello.has_groups && hello.has_signatures && hello.has_key_share) {
            return Err(Error::Fatal(Alert::MissingExtension));
        }
        if !(hello.offers_suite && hello.offers_group && hello.offers_signature) {
            return Err(Error::Fatal(Alert::HandshakeFailure));
        }
        if let Some(offered) = hello.alpn {
            if !self.config.alpn.is_empty() {
                let chosen = self.config.alpn.iter().position(|ours| {
                    let mut theirs = offered;
                    std::iter::from_fn(|| theirs.vec8()).any(|p| p.rest() == ours.as_slice())
                });
                self.alpn = Some(chosen.ok_or(Error::Fatal(Alert::NoApplicationProtocol))?);
            }
        }
        self.server_name = hello.server_name.map(str::to_owned);
        if let Some(quic) = &mut self.quic {
            // QUIC requires both its parameters and an agreed protocol.
            let parameters = hello
                .transport_parameters
                .ok_or(Error::Fatal(Alert::MissingExtension))?;
            quic.peer_parameters = Some(parameters.to_vec());
            if self.alpn.is_none() {
                return Err(Error::Fatal(Alert::NoApplicationProtocol));
            }
        } else if hello.transport_parameters.is_some() {
            // The extension is only meaningful inside QUIC.
            return Err(Error::Fatal(Alert::IllegalParameter));
        }

        let Some(peer_share) = hello.key_share else {
            // The client supports X25519 but sent no share for it: ask
            // once for one.
            if self.state == State::Retry {
                return Err(Error::Fatal(Alert::IllegalParameter));
            }
            return self.hello_retry(hello.session_id, message);
        };
        self.transcript.update(message);

        let shared = x25519::x25519(&self.ephemeral, &peer_share)
            .ok_or(Error::Fatal(Alert::IllegalParameter))?;

        let public = x25519::public_key(&self.ephemeral);
        let random = self.random;
        let mut flight = Vec::with_capacity(256);
        server_hello(&mut flight, &random, hello.session_id, |out| {
            out.extend_from_slice(&X25519.to_be_bytes());
            with_len(out, 2, |out| out.extend_from_slice(&public));
        });
        self.transcript.update(&flight);
        self.send_handshake(&flight)?;
        if self.state == State::Start && self.quic.is_none() {
            // Sent once, for middleboxes that expect TLS 1.2's shape.
            self.plain_record(content::CHANGE_CIPHER_SPEC, &[1]);
        }

        // The key schedule (RFC 8446, section 7.1).
        let zeros = [0u8; 32];
        let empty_hash = Sha256::digest(&[]);
        let early = hkdf::extract::<Sha256>(&[], &zeros);
        let handshake_secret =
            hkdf::extract::<Sha256>(&derive_secret(&early, b"derived", &empty_hash), &shared);
        let hello_hash = self.transcript.clone().finish();
        let client_handshake = derive_secret(&handshake_secret, b"c hs traffic", &hello_hash);
        let server_handshake = derive_secret(&handshake_secret, b"s hs traffic", &hello_hash);
        let master = hkdf::extract::<Sha256>(
            &derive_secret(&handshake_secret, b"derived", &empty_hash),
            &zeros,
        );
        match &mut self.quic {
            Some(quic) => {
                quic.handshake_secrets = Some(QuicSecrets {
                    client: client_handshake,
                    server: server_handshake,
                });
            }
            None => {
                self.read = Some(Keys::new(client_handshake));
                self.write = Some(Keys::new(server_handshake));
            }
        }

        // EncryptedExtensions, Certificate, CertificateVerify, Finished.
        flight.clear();
        message_into(&mut flight, handshake::ENCRYPTED_EXTENSIONS, |out| {
            with_len(out, 2, |out| {
                if let Some(quic) = &self.quic {
                    out.extend_from_slice(&extension::QUIC_TRANSPORT_PARAMETERS.to_be_bytes());
                    with_len(out, 2, |out| out.extend_from_slice(&quic.parameters));
                }
                if let Some(protocol) = self.alpn.and_then(|i| self.config.alpn.get(i)) {
                    out.extend_from_slice(&extension::ALPN.to_be_bytes());
                    with_len(out, 2, |out| {
                        with_len(out, 2, |out| {
                            with_len(out, 1, |out| out.extend_from_slice(protocol));
                        });
                    });
                }
            });
        });
        let config = self.config.clone();
        message_into(&mut flight, handshake::CERTIFICATE, |out| {
            out.extend_from_slice(&config.certificate_message);
        });
        self.transcript.update(&flight);

        // The signature covers a fixed prefix and the transcript so far.
        let mut signed = Vec::with_capacity(130);
        signed.extend_from_slice(&[0x20; 64]);
        signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        signed.extend_from_slice(&self.transcript.clone().finish());
        let signature = config.key.sign(&signed);
        let verify_at = flight.len();
        message_into(&mut flight, handshake::CERTIFICATE_VERIFY, |out| {
            out.extend_from_slice(&ECDSA_SECP256R1_SHA256.to_be_bytes());
            with_len(out, 2, |out| signature.write_der(out));
        });
        self.transcript
            .update(flight.get(verify_at..).unwrap_or(&[]));

        let finished_key = |secret: &Secret| {
            let mut key = [0u8; 32];
            hkdf::expand_label::<Sha256>(secret, b"finished", &[], &mut key);
            key
        };
        let verify_data = Hmac::<Sha256>::mac(
            &finished_key(&server_handshake),
            &self.transcript.clone().finish(),
        );
        let finished_at = flight.len();
        message_into(&mut flight, handshake::FINISHED, |out| {
            out.extend_from_slice(&verify_data);
        });
        self.transcript
            .update(flight.get(finished_at..).unwrap_or(&[]));
        self.send_handshake(&flight)?;

        // Application secrets come from the transcript through our
        // Finished; the client's Finished covers the same transcript.
        let finished_hash = self.transcript.clone().finish();
        self.expected_finished =
            Hmac::<Sha256>::mac(&finished_key(&client_handshake), &finished_hash);
        self.client_application = derive_secret(&master, b"c ap traffic", &finished_hash);
        let server_application = derive_secret(&master, b"s ap traffic", &finished_hash);
        match &mut self.quic {
            Some(quic) => {
                quic.application_secrets = Some(QuicSecrets {
                    client: self.client_application,
                    server: server_application,
                });
            }
            None => self.write = Some(Keys::new(server_application)),
        }
        self.state = State::AwaitFinished;
        Ok(())
    }

    fn hello_retry(&mut self, session_id: &[u8], client_hello: &[u8]) -> Result<(), Error> {
        // The first ClientHello enters the transcript as a hash of
        // itself (RFC 8446, section 4.4.1).
        let hash = Sha256::digest(client_hello);
        self.transcript.update(&[handshake::MESSAGE_HASH, 0, 0, 32]);
        self.transcript.update(&hash);

        let mut retry = Vec::with_capacity(96);
        server_hello(&mut retry, &RETRY_RANDOM, session_id, |out| {
            out.extend_from_slice(&X25519.to_be_bytes());
        });
        self.transcript.update(&retry);
        self.send_handshake(&retry)?;
        if self.quic.is_none() {
            self.plain_record(content::CHANGE_CIPHER_SPEC, &[1]);
        }
        self.state = State::Retry;
        Ok(())
    }

    fn client_finished(&mut self, body: &[u8]) -> Result<(), Error> {
        if !constant_time_eq(body, &self.expected_finished) {
            return Err(Error::Fatal(Alert::DecryptError));
        }
        if self.quic.is_none() {
            self.read = Some(Keys::new(self.client_application));
        }
        self.state = State::Connected;
        Ok(())
    }

    fn key_update(&mut self, body: &[u8]) -> Result<(), Error> {
        let requested = match body {
            [0] => false,
            [1] => true,
            _ => return Err(Error::Fatal(Alert::IllegalParameter)),
        };
        // A stream of nothing but key updates is abuse, not rekeying.
        self.idle()?;
        self.read = self.read.as_ref().map(Keys::next);
        if requested && !self.close_sent {
            self.seal(content::HANDSHAKE, &[handshake::KEY_UPDATE, 0, 0, 1, 0])?;
            self.write = self.write.as_ref().map(Keys::next);
        }
        Ok(())
    }
}

/// Append a handshake message of type `kind`, its body written by `fill`.
fn message_into(out: &mut Vec<u8>, kind: u8, fill: impl FnOnce(&mut Vec<u8>)) {
    out.push(kind);
    with_len(out, 3, fill);
}

/// Append a ServerHello (or, with the retry random, a HelloRetryRequest)
/// whose key_share extension holds what `key_share` writes.
fn server_hello(
    out: &mut Vec<u8>,
    random: &[u8; 32],
    session_id: &[u8],
    key_share: impl FnOnce(&mut Vec<u8>),
) {
    message_into(out, handshake::SERVER_HELLO, |out| {
        out.extend_from_slice(&[3, 3]); // legacy_version: TLS 1.2
        out.extend_from_slice(random);
        with_len(out, 1, |out| out.extend_from_slice(session_id));
        out.extend_from_slice(&CHACHA20_POLY1305_SHA256.to_be_bytes());
        out.push(0); // No compression.
        with_len(out, 2, |out| {
            out.extend_from_slice(&extension::SUPPORTED_VERSIONS.to_be_bytes());
            with_len(out, 2, |out| out.extend_from_slice(&TLS13.to_be_bytes()));
            out.extend_from_slice(&extension::KEY_SHARE.to_be_bytes());
            with_len(out, 2, key_share);
        });
    });
}
