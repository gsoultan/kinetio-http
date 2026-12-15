//! The ChaCha20 stream cipher (RFC 8439).

// Every index is a constant or a loop counter within a fixed-size array.
#![allow(clippy::indexing_slicing)]

/// ChaCha20 under one key and nonce.
#[derive(Clone, Debug)]
pub struct ChaCha20 {
    state: [u32; 16],
}

#[inline(always)]
fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl ChaCha20 {
    /// A cipher for `key` and `nonce`. A nonce must never be used twice
    /// under one key.
    #[must_use]
    pub fn new(key: &[u8; 32], nonce: &[u8; 12]) -> ChaCha20 {
        let mut state = [0u32; 16];
        state[0] = 0x6170_7865;
        state[1] = 0x3320_646e;
        state[2] = 0x7962_2d32;
        state[3] = 0x6b20_6574;
        for (word, bytes) in state[4..12].iter_mut().zip(key.chunks_exact(4)) {
            *word = le32(bytes);
        }
        for (word, bytes) in state[13..16].iter_mut().zip(nonce.chunks_exact(4)) {
            *word = le32(bytes);
        }
        ChaCha20 { state }
    }

    /// The 64-byte key stream block numbered `counter`.
    #[must_use]
    pub fn block(&self, counter: u32) -> [u8; 64] {
        let mut initial = self.state;
        initial[12] = counter;
        let mut s = initial;
        for _ in 0..10 {
            quarter(&mut s, 0, 4, 8, 12);
            quarter(&mut s, 1, 5, 9, 13);
            quarter(&mut s, 2, 6, 10, 14);
            quarter(&mut s, 3, 7, 11, 15);
            quarter(&mut s, 0, 5, 10, 15);
            quarter(&mut s, 1, 6, 11, 12);
            quarter(&mut s, 2, 7, 8, 13);
            quarter(&mut s, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for ((chunk, word), start) in out.chunks_exact_mut(4).zip(s).zip(initial) {
            chunk.copy_from_slice(&word.wrapping_add(start).to_le_bytes());
        }
        out
    }

    /// Encrypt or decrypt `data` in place, starting at block `counter`.
    pub fn apply(&self, mut counter: u32, data: &mut [u8]) {
        for chunk in data.chunks_mut(64) {
            let block = self.block(counter);
            counter = counter.wrapping_add(1);
            for (byte, key) in chunk.iter_mut().zip(block) {
                *byte ^= key;
            }
        }
    }
}
