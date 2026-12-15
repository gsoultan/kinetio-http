//! Packet protection keys (RFC 9001, section 5). The cryptography is
//! rustls's; this module only names the pieces.

use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use rustls::quic::{DirectionalKeys, HeaderProtectionKey, PacketKey, Version};

/// Which end of the connection a set of keys protects packets from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Packets the client sends.
    Client,
    /// Packets the server sends.
    Server,
}

/// The keys for one direction at one encryption level.
pub struct Keys {
    /// Protects packet payloads. A key update replaces it.
    pub packet: Box<dyn PacketKey>,
    /// Protects the first byte and the packet number.
    pub header: Box<dyn HeaderProtectionKey>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys")
    }
}

impl From<DirectionalKeys> for Keys {
    fn from(keys: DirectionalKeys) -> Keys {
        Keys {
            packet: keys.packet,
            header: keys.header,
        }
    }
}

/// The keys for Initial packets, derived from the destination connection
/// ID of the client's first packet: those for what the client sends,
/// then those for what the server sends. `None` only if the cryptography
/// provider lacks QUIC support, which aws-lc-rs's does not.
#[must_use]
pub fn initial(client_dcid: &[u8]) -> Option<(Keys, Keys)> {
    let suite = TLS13_AES_128_GCM_SHA256.tls13()?;
    let keys = rustls::quic::Keys::initial(
        Version::V1,
        suite,
        suite.quic?,
        client_dcid,
        rustls::Side::Server,
    );
    Some((keys.remote.into(), keys.local.into()))
}

impl Keys {
    /// The Initial keys for packets sent by `side`; see [`initial`].
    #[must_use]
    pub fn initial(client_dcid: &[u8], side: Side) -> Option<Keys> {
        let (client, server) = initial(client_dcid)?;
        Some(match side {
            Side::Client => client,
            Side::Server => server,
        })
    }
}
