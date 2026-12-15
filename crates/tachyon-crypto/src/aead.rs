//! Authenticated encryption: ChaCha20-Poly1305 (RFC 8439).

use crate::chacha20::ChaCha20;
use crate::constant_time_eq;
use crate::poly1305::Poly1305;

/// Bytes the tag adds to a message.
pub const TAG_LEN: usize = 16;

/// The ciphertext was forged, damaged or opened with the wrong key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenError;

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("authentication failed")
    }
}

impl std::error::Error for OpenError {}

/// ChaCha20-Poly1305 under one key.
#[derive(Clone)]
pub struct ChaCha20Poly1305 {
    key: [u8; 32],
}

impl std::fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChaCha20Poly1305")
    }
}

impl ChaCha20Poly1305 {
    /// A cipher under `key`.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305 { key: *key }
    }

    fn tag(cipher: &ChaCha20, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let block = cipher.block(0);
        let mut key = [0u8; 32];
        for (k, b) in key.iter_mut().zip(block) {
            *k = b;
        }
        let mut mac = Poly1305::new(&key);
        mac.update(aad);
        mac.pad16();
        mac.update(ciphertext);
        mac.pad16();
        mac.update(&(aad.len() as u64).to_le_bytes());
        mac.update(&(ciphertext.len() as u64).to_le_bytes());
        mac.finish()
    }

    /// Encrypt the last `buf.len() - start` bytes of `buf` in place and
    /// append the tag. `nonce` must never repeat under one key.
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>, start: usize) {
        let cipher = ChaCha20::new(&self.key, nonce);
        let message = buf.get_mut(start..).unwrap_or(&mut []);
        cipher.apply(1, message);
        let tag = ChaCha20Poly1305::tag(&cipher, aad, message);
        buf.extend_from_slice(&tag);
    }

    /// Check and decrypt `buf` (ciphertext followed by tag) in place,
    /// returning the plaintext, which is the front of `buf`.
    ///
    /// # Errors
    /// If the tag does not match. `buf` is then left as it was.
    pub fn open<'a>(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &'a mut [u8],
    ) -> Result<&'a mut [u8], OpenError> {
        let split = buf.len().checked_sub(TAG_LEN).ok_or(OpenError)?;
        let (ciphertext, tag) = buf.split_at_mut(split);
        let cipher = ChaCha20::new(&self.key, nonce);
        let expected = ChaCha20Poly1305::tag(&cipher, aad, ciphertext);
        if !constant_time_eq(&expected, tag) {
            return Err(OpenError);
        }
        cipher.apply(1, ciphertext);
        Ok(ciphertext)
    }
}
