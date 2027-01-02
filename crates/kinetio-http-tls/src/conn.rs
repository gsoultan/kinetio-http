//! One TLS connection, driven with plain buffers.

use std::any::Any;
use std::io::{Read, Write};
use std::sync::Arc;

use kinetio_http_core::TlsInfo;
use rustls::pki_types::ServerName;
use rustls::AlertDescription;

use crate::hello::MAX_HELLO;
use crate::{Choice, ClientConfig, Hello, ServerConfig};

/// The bytes before each record: its type, version and length.
const RECORD_HEADER: usize = 5;

/// A server's connection whose settings await the client's hello.
struct Waiting {
    config: ServerConfig,
    /// Everything received, for the connection with the chosen settings.
    records: Vec<u8>,
    /// How many of them have been unpacked.
    unpacked: usize,
    /// What the records so far hold.
    handshake: Vec<u8>,
}

/// What came of a hello.
enum Heard {
    More,
    Chosen(Choice, Option<String>),
    Refused(AlertDescription, rustls::Error),
}

type Mark = Option<Arc<dyn Any + Send + Sync>>;

impl Waiting {
    /// Unpack the records that are complete, up to the end of the hello:
    /// early data may come after it, which is not for here. `false` if
    /// they are not those of a handshake.
    fn unpack(&mut self) -> bool {
        while let Some(rest) = self.records.get(self.unpacked..) {
            let Some(&[kind, major, _, high, low]) = rest.first_chunk::<RECORD_HEADER>() else {
                // Something else than TLS is recognized by its first byte.
                return rest.first().is_none_or(|&kind| kind == 22);
            };
            let length = usize::from(u16::from_be_bytes([high, low]));
            // A record holds 16 KiB at most before it is encrypted.
            if kind != 22 || major != 3 || length == 0 || length > 16 * 1024 {
                return false;
            }
            let end = RECORD_HEADER + length;
            let Some(content) = rest.get(RECORD_HEADER..end) else {
                return true;
            };
            self.handshake.extend_from_slice(content);
            self.unpacked += end;
            if self.handshake.len() > MAX_HELLO
                || !matches!(Hello::parse(&self.handshake, false), Ok(None))
            {
                return true;
            }
        }
        true
    }

    fn read(&mut self, input: &[u8]) -> Heard {
        self.records.extend_from_slice(input);
        let malformed = || {
            let error = rustls::Error::General("the client's hello cannot be read".into());
            Heard::Refused(AlertDescription::DecodeError, error)
        };
        if !self.unpack() {
            return malformed();
        }
        let hello = match Hello::parse(&self.handshake, false) {
            Ok(Some(hello)) => hello,
            Ok(None) => return Heard::More,
            Err(_) => return malformed(),
        };
        let Some(choice) = self.config.choose(&hello) else {
            let error = rustls::Error::General("there are no settings for this client".into());
            return Heard::Refused(AlertDescription::UnrecognisedName, error);
        };
        Heard::Chosen(choice, hello.server_name().map(str::to_owned))
    }
}

/// One TLS connection, the server's side or the client's, free of I/O.
///
/// Feed bytes from the network to [`read_tls`](Self::read_tls); send what
/// accumulates in [`outgoing`](Self::outgoing); take decrypted data from
/// [`plaintext`](Self::plaintext); encrypt data to send with
/// [`write`](Self::write).
pub struct Connection {
    /// While the settings are awaited, one with settings that will not be
    /// used, which is given nothing.
    tls: rustls::Connection,
    waiting: Option<Box<Waiting>>,
    /// The name the settings were chosen for, until the handshake ends.
    chosen_for: Option<Option<String>>,
    mark: Mark,
    outgoing: Vec<u8>,
    plaintext: Vec<u8>,
    peer_closed: bool,
    failed: bool,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// A server's connection, waiting for the client's first bytes.
    ///
    /// # Errors
    /// If `config` cannot serve connections.
    pub fn server(config: &ServerConfig) -> Result<Connection, rustls::Error> {
        let tls = rustls::ServerConnection::new(config.rustls().clone())?;
        let mut connection = Connection::wrap(tls.into());
        connection.waiting = config.has_chooser().then(|| {
            Box::new(Waiting {
                config: config.clone(),
                records: Vec::new(),
                unpacked: 0,
                handshake: Vec::new(),
            })
        });
        Ok(connection)
    }

    /// A client's connection to `host`, whose certificate must name it.
    /// Its first flight is ready in [`outgoing`](Self::outgoing) at once.
    ///
    /// # Errors
    /// If `host` is neither a DNS name nor an IP address.
    pub fn client(config: &ClientConfig, host: &str) -> Result<Connection, rustls::Error> {
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| rustls::Error::General(format!("not a server name: {host}")))?;
        let tls = rustls::ClientConnection::new(config.rustls().clone(), name)?;
        let mut connection = Connection::wrap(tls.into());
        connection.collect_outgoing();
        Ok(connection)
    }

    fn wrap(mut tls: rustls::Connection) -> Connection {
        // Whatever is written is moved to `outgoing` at once, so rustls
        // never holds more than one call's worth.
        tls.set_buffer_limit(None);
        Connection {
            tls,
            waiting: None,
            chosen_for: None,
            mark: None,
            outgoing: Vec::new(),
            plaintext: Vec::new(),
            peer_closed: false,
            failed: false,
        }
    }

    /// Whether the handshake is still in progress.
    #[must_use]
    pub fn is_handshaking(&self) -> bool {
        self.tls.is_handshaking()
    }

    /// The protocol agreed with ALPN, once the handshake has got that far.
    #[must_use]
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// On a server, the host name the client asked for with SNI, if it
    /// sent one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        match &self.tls {
            rustls::Connection::Server(server) => server.server_name(),
            rustls::Connection::Client(_) => None,
        }
    }

    /// What the handshake settled, once it is complete.
    #[must_use]
    pub fn info(&self) -> Option<TlsInfo> {
        if self.failed || self.is_handshaking() {
            return None;
        }
        let mut info = TlsInfo::default();
        info.server_name = self.server_name().map(str::to_owned);
        info.mark = self.mark.clone();
        describe(&self.tls, &mut info);
        Some(info)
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

    /// Move what rustls wants sent into `outgoing`.
    fn collect_outgoing(&mut self) {
        while self.tls.wants_write() {
            // Writing to a Vec cannot fail.
            if self.tls.write_tls(&mut self.outgoing).is_err() {
                break;
            }
        }
    }

    /// Process bytes received from the peer.
    ///
    /// # Errors
    /// If the peer broke the protocol or sent a fatal alert. An alert for
    /// the peer may be waiting in [`outgoing`](Self::outgoing); after
    /// sending it, close the connection.
    pub fn read_tls(&mut self, input: &[u8]) -> Result<(), rustls::Error> {
        if self.failed {
            return Err(rustls::Error::General("the connection has failed".into()));
        }
        let Some(mut waiting) = self.waiting.take() else {
            return self.process(input);
        };
        match waiting.read(input) {
            Heard::More => {
                self.waiting = Some(waiting);
                Ok(())
            }
            Heard::Chosen(choice, name) => {
                self.tls = match rustls::ServerConnection::new(choice.config) {
                    Ok(tls) => tls.into(),
                    Err(error) => return self.refuse(AlertDescription::InternalError, error),
                };
                self.tls.set_buffer_limit(None);
                (self.chosen_for, self.mark) = (Some(name), choice.mark);
                self.process(&waiting.records)
            }
            Heard::Refused(alert, error) => self.refuse(alert, error),
        }
    }

    /// Turn a client away before there are settings for it.
    fn refuse(
        &mut self,
        alert: AlertDescription,
        error: rustls::Error,
    ) -> Result<(), rustls::Error> {
        self.failed = true;
        // A fatal alert, on its own in a record.
        self.outgoing
            .extend_from_slice(&[21, 3, 3, 0, 2, 2, alert.into()]);
        Err(error)
    }

    fn process(&mut self, mut input: &[u8]) -> Result<(), rustls::Error> {
        while !input.is_empty() {
            // Reading from a slice cannot fail; rustls refuses only when
            // its buffer is full, which processing below empties.
            let taken = self.tls.read_tls(&mut input).unwrap_or(0);
            let state = match self.tls.process_new_packets() {
                Ok(state) => state,
                Err(error) => {
                    self.failed = true;
                    self.collect_outgoing();
                    return Err(error);
                }
            };
            let ready = state.plaintext_bytes_to_read();
            self.peer_closed |= state.peer_has_closed();
            self.check_name()?;
            if ready > 0 {
                let start = self.plaintext.len();
                self.plaintext.resize(start + ready, 0);
                let read = self
                    .plaintext
                    .get_mut(start..)
                    .and_then(|space| self.tls.reader().read(space).ok())
                    .unwrap_or(0);
                self.plaintext.truncate(start + read);
            }
            if taken == 0 && ready == 0 {
                // No progress is possible: give up rather than spin.
                self.failed = true;
                return Err(rustls::Error::General("TLS input stalled".into()));
            }
        }
        self.collect_outgoing();
        Ok(())
    }

    /// Fail if the settings were chosen for another name than the one the
    /// handshake was about. Both are read from the same message, so this
    /// does not happen; but if two readers ever disagreed, a client could
    /// get past what its host asks for.
    fn check_name(&mut self) -> Result<(), rustls::Error> {
        if self.tls.is_handshaking() {
            return Ok(());
        }
        match self.chosen_for.take() {
            Some(name) if name.as_deref() != self.server_name() => {
                self.failed = true;
                let error = "the settings were chosen for another name";
                Err(rustls::Error::General(error.into()))
            }
            _ => Ok(()),
        }
    }

    /// Encrypt application data for the peer. Returns `false`, sending
    /// nothing, unless the handshake is complete and the connection is
    /// still usable.
    pub fn write(&mut self, data: &[u8]) -> bool {
        if self.failed || self.tls.is_handshaking() {
            return false;
        }
        let written = self.tls.writer().write_all(data).is_ok();
        self.collect_outgoing();
        written
    }

    /// Tell the peer that nothing more will be sent.
    pub fn send_close_notify(&mut self) {
        self.tls.send_close_notify();
        self.collect_outgoing();
    }
}

/// Fill `info` with what `tls` has settled, whether over TCP or QUIC.
pub fn describe(tls: &rustls::CommonState, info: &mut TlsInfo) {
    info.version = tls.protocol_version().map_or(0, u16::from);
    info.cipher_suite = tls
        .negotiated_cipher_suite()
        .map_or(0, |suite| suite.suite().into());
    info.certificates = tls
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .map(|certificate| certificate.to_vec())
        .collect();
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Two readers of one hello that disagree about the name must not end
    /// in a connection.
    #[test]
    fn settings_for_another_name_end_the_connection() {
        let read = |name: &str| {
            let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
            std::fs::read_to_string(folder.join(name)).unwrap()
        };
        let config = ServerConfig::from_pem(&read("chain.pem"), &read("pkcs8.pem")).unwrap();
        for (name, is_right) in [("localhost", true), ("other.test", false)] {
            let trusting = ClientConfig::with_roots_pem(&read("ca.pem")).unwrap();
            let mut client = Connection::client(&trusting, "localhost").unwrap();
            let mut server = Connection::server(&config).unwrap();
            server.chosen_for = Some(Some(name.to_owned()));
            server.read_tls(&std::mem::take(client.outgoing())).unwrap();
            client.read_tls(&std::mem::take(server.outgoing())).unwrap();
            let end = server.read_tls(&std::mem::take(client.outgoing()));
            assert_eq!(end.is_ok(), is_right);
            assert_eq!(server.info().is_some(), is_right);
        }
    }
}
