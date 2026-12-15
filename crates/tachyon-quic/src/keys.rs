//! Packet protection keys (RFC 9001, section 5).

use tachyon_crypto::aead::{ChaCha20Poly1305, OpenError};
use tachyon_crypto::aes::{Aes128, Aes128Gcm};
use tachyon_crypto::chacha20::ChaCha20;
use tachyon_crypto::hash::Sha256;
use tachyon_crypto::hkdf;

/// The salt that turns a connection ID into QUIC v1's Initial secrets.
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Which end of the connection a set of keys protects packets from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Packets the client sends.
    Client,
    /// Packets the server sends.
    Server,
}

/// The cipher suites packets are protected with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    /// AES-128-GCM: always used for Initial packets.
    Aes128Gcm,
    /// ChaCha20-Poly1305: what the TLS handshake here negotiates.
    ChaCha20Poly1305,
}

enum Aead {
    Aes(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

enum HeaderKey {
    Aes(Aes128),
    ChaCha([u8; 32]),
}

/// The keys for one direction at one encryption level.
pub struct Keys {
    aead: Aead,
    iv: [u8; 12],
    header: HeaderKey,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys")
    }
}

fn label<const N: usize>(secret: &[u8; 32], name: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    hkdf::expand_label::<Sha256>(secret, name, &[], &mut out);
    out
}

impl Keys {
    /// The keys for Initial packets sent by `side`, derived from the
    /// destination connection ID of the client's first packet.
    #[must_use]
    pub fn initial(client_dcid: &[u8], side: Side) -> Keys {
        let initial = hkdf::extract::<Sha256>(&INITIAL_SALT, client_dcid);
        let name: &[u8] = match side {
            Side::Client => b"client in",
            Side::Server => b"server in",
        };
        Keys::from_secret(Suite::Aes128Gcm, &label(&initial, name))
    }

    /// The keys a TLS traffic secret expands to.
    #[must_use]
    pub fn from_secret(suite: Suite, secret: &[u8; 32]) -> Keys {
        let iv = label(secret, b"quic iv");
        match suite {
            Suite::Aes128Gcm => Keys {
                aead: Aead::Aes(Aes128Gcm::new(&label(secret, b"quic key"))),
                iv,
                header: HeaderKey::Aes(Aes128::new(&label(secret, b"quic hp"))),
            },
            Suite::ChaCha20Poly1305 => Keys {
                aead: Aead::ChaCha(ChaCha20Poly1305::new(&label(secret, b"quic key"))),
                iv,
                header: HeaderKey::ChaCha(label(secret, b"quic hp")),
            },
        }
    }

    fn nonce(&self, packet_number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, p) in nonce.iter_mut().skip(4).zip(packet_number.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }

    /// Encrypt `buf[start..]` in place and append the tag; `header` is
    /// the packet's header, which is authenticated with it.
    pub fn seal(&self, packet_number: u64, header: &[u8], buf: &mut Vec<u8>, start: usize) {
        let nonce = self.nonce(packet_number);
        match &self.aead {
            Aead::Aes(aead) => aead.seal(&nonce, header, buf, start),
            Aead::ChaCha(aead) => aead.seal(&nonce, header, buf, start),
        }
    }

    /// Check and decrypt `payload` (ciphertext and tag) in place.
    ///
    /// # Errors
    /// If the packet is not authentic.
    pub fn open<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a mut [u8], OpenError> {
        let nonce = self.nonce(packet_number);
        match &self.aead {
            Aead::Aes(aead) => aead.open(&nonce, header, payload),
            Aead::ChaCha(aead) => aead.open(&nonce, header, payload),
        }
    }

    /// The five mask bytes that hide a packet's first byte and packet
    /// number, from a sample of its ciphertext.
    #[must_use]
    pub fn header_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut mask = [0u8; 5];
        match &self.header {
            HeaderKey::Aes(cipher) => {
                let block = cipher.encrypt_block(sample);
                for (m, b) in mask.iter_mut().zip(block) {
                    *m = b;
                }
            }
            HeaderKey::ChaCha(key) => {
                let (counter, nonce) = sample.split_at(4);
                let counter = counter.try_into().map_or(0, u32::from_le_bytes);
                let nonce: [u8; 12] = nonce.try_into().unwrap_or([0; 12]);
                ChaCha20::new(key, &nonce).apply(counter, &mut mask);
            }
        }
        mask
    }
}
