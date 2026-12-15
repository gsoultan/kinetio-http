//! HMAC (RFC 2104).

use crate::hash::Hash;

/// The longest block of the supported hashes.
const MAX_BLOCK: usize = 128;

/// An HMAC computation in progress.
#[derive(Clone, Debug)]
pub struct Hmac<H: Hash> {
    inner: H,
    outer: H,
}

impl<H: Hash> Hmac<H> {
    /// Start an HMAC under `key`.
    #[must_use]
    pub fn new(key: &[u8]) -> Hmac<H> {
        let mut block = [0u8; MAX_BLOCK];
        let block = block.get_mut(..H::BLOCK).unwrap_or(&mut []);
        if key.len() > block.len() {
            let digest = H::digest(key);
            for (b, k) in block.iter_mut().zip(digest.as_ref()) {
                *b = *k;
            }
        } else {
            for (b, k) in block.iter_mut().zip(key) {
                *b = *k;
            }
        }
        let mut inner = H::new();
        let mut outer = H::new();
        block.iter_mut().for_each(|b| *b ^= 0x36);
        inner.update(block);
        block.iter_mut().for_each(|b| *b ^= 0x36 ^ 0x5c);
        outer.update(block);
        block.iter_mut().for_each(|b| *b = 0);
        Hmac { inner, outer }
    }

    /// Absorb `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Produce the tag.
    #[must_use]
    pub fn finish(mut self) -> H::Digest {
        self.outer.update(self.inner.finish().as_ref());
        self.outer.finish()
    }

    /// The tag of `data` under `key`, in one step.
    #[must_use]
    pub fn mac(key: &[u8], data: &[u8]) -> H::Digest {
        let mut hmac = Hmac::<H>::new(key);
        hmac.update(data);
        hmac.finish()
    }
}
