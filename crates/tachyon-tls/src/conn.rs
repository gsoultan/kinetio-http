//! One TLS connection, driven with plain buffers.

use std::io::{Read, Write};

use crate::ServerConfig;

/// A server's side of one TLS connection, free of I/O.
///
/// Feed bytes from the network to [`read_tls`](Self::read_tls); send what
/// accumulates in [`outgoing`](Self::outgoing); take decrypted data from
/// [`plaintext`](Self::plaintext); encrypt data to send with
/// [`write`](Self::write).
pub struct ServerConnection {
    tls: rustls::ServerConnection,
    outgoing: Vec<u8>,
    plaintext: Vec<u8>,
    peer_closed: bool,
    failed: bool,
}

impl std::fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConnection")
            .field("handshaking", &self.is_handshaking())
            .finish_non_exhaustive()
    }
}

impl ServerConnection {
    /// A connection waiting for the client's first bytes.
    ///
    /// # Errors
    /// If `config` cannot serve connections.
    pub fn new(config: &ServerConfig) -> Result<ServerConnection, rustls::Error> {
        let mut tls = rustls::ServerConnection::new(config.rustls().clone())?;
        // Whatever is written is moved to `outgoing` at once, so rustls
        // never holds more than one call's worth.
        tls.set_buffer_limit(None);
        Ok(ServerConnection {
            tls,
            outgoing: Vec::new(),
            plaintext: Vec::new(),
            peer_closed: false,
            failed: false,
        })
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

    /// The host name the client asked for with SNI, if it sent one.
    #[must_use]
    pub fn server_name(&self) -> Option<&str> {
        self.tls.server_name()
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
    pub fn read_tls(&mut self, mut input: &[u8]) -> Result<(), rustls::Error> {
        if self.failed {
            return Err(rustls::Error::General("the connection has failed".into()));
        }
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
            self.peer_closed |= state.peer_has_closed();
            if taken == 0 && ready == 0 {
                // No progress is possible: give up rather than spin.
                self.failed = true;
                return Err(rustls::Error::General("TLS input stalled".into()));
            }
        }
        self.collect_outgoing();
        Ok(())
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
