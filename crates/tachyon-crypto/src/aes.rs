//! AES-128 (FIPS 197) and AES-128-GCM (NIST SP 800-38D).
//!
//! QUIC protects its first packets with AES-128-GCM whatever cipher the
//! handshake then agrees on, so it cannot be left out. This implementation
//! is built for safety over speed: the S-box is computed arithmetically
//! on all sixteen bytes of the state at once, and GHASH multiplies bit by
//! bit under masks, so no table is ever indexed by secret data. It
//! manages a few megabytes per second, which is plenty for handshake
//! packets and too slow for bulk traffic; ChaCha20-Poly1305 carries that.

// Every index is a constant or a loop counter within a fixed-size array.
#![allow(clippy::indexing_slicing)]

use crate::aead::{OpenError, TAG_LEN};
use crate::constant_time_eq;

/// `0x01` in every byte.
const ONES: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;

/// Multiply each of the sixteen bytes by x in GF(2^8).
fn xtime(a: u128) -> u128 {
    let high = (a >> 7) & ONES;
    ((a & (ONES * 0x7f)) << 1) ^ (high * 0x1b)
}

/// Multiply the sixteen bytes of `a` by those of `b` in GF(2^8), byte by
/// byte.
fn gf_mul(mut a: u128, b: u128) -> u128 {
    let mut out = 0;
    for bit in 0..8 {
        let mask = ((b >> bit) & ONES) * 0xff;
        out ^= a & mask;
        a = xtime(a);
    }
    out
}

/// Rotate each byte left by `k` bits.
fn rotl_bytes(a: u128, k: u32) -> u128 {
    let low = ONES * u128::from(0xffu8 >> k);
    ((a & low) << k) | ((a >> (8 - k)) & (ONES * u128::from((1u8 << k) - 1)))
}

/// The AES S-box applied to every byte: the inverse in GF(2^8) (as the
/// 254th power, since zero must map to zero) and then the affine map.
fn sub_bytes(x: u128) -> u128 {
    let x2 = gf_mul(x, x);
    let x3 = gf_mul(x2, x);
    let x6 = gf_mul(x3, x3);
    let x12 = gf_mul(x6, x6);
    let x15 = gf_mul(x12, x3);
    let x30 = gf_mul(x15, x15);
    let x60 = gf_mul(x30, x30);
    let x120 = gf_mul(x60, x60);
    let x126 = gf_mul(x120, x6);
    let x127 = gf_mul(x126, x);
    let inv = gf_mul(x127, x127);
    inv ^ rotl_bytes(inv, 1)
        ^ rotl_bytes(inv, 2)
        ^ rotl_bytes(inv, 3)
        ^ rotl_bytes(inv, 4)
        ^ (ONES * 0x63)
}

/// Where each byte of the state comes from in ShiftRows.
const SHIFT_ROWS: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];

fn shift_rows(state: u128) -> u128 {
    let bytes = state.to_le_bytes();
    let mut out = [0u8; 16];
    for (o, from) in out.iter_mut().zip(SHIFT_ROWS) {
        *o = bytes[from];
    }
    u128::from_le_bytes(out)
}

fn mix_columns(state: u128) -> u128 {
    let doubled = xtime(state);
    // Within each 32-bit column, bring the next byte down to this one.
    let rotate = |v: u128, bits: u32| {
        let mut out = 0u128;
        for column in 0..4 {
            let word = (v >> (32 * column)) as u32;
            out |= u128::from(word.rotate_right(bits)) << (32 * column);
        }
        out
    };
    doubled ^ rotate(doubled ^ state, 8) ^ rotate(state, 16) ^ rotate(state, 24)
}

/// The AES-128 block cipher, encryption direction only (GCM and QUIC's
/// header protection need nothing else).
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [u128; 11],
}

impl std::fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Aes128")
    }
}

impl Aes128 {
    /// A cipher under `key`.
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Aes128 {
        let mut words = [[0u8; 4]; 44];
        for (word, bytes) in words.iter_mut().zip(key.chunks_exact(4)) {
            word.copy_from_slice(bytes);
        }
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut temp = words[i - 1];
            if i % 4 == 0 {
                temp.rotate_left(1);
                let substituted = sub_bytes(u128::from(u32::from_le_bytes(temp)));
                temp = (substituted as u32).to_le_bytes();
                temp[0] ^= rcon;
                rcon = (rcon << 1) ^ (0x1b * (rcon >> 7));
            }
            for (t, previous) in temp.iter_mut().zip(words[i - 4]) {
                *t ^= previous;
            }
            words[i] = temp;
        }
        let mut round_keys = [0u128; 11];
        for (round_key, chunk) in round_keys.iter_mut().zip(words.chunks_exact(4)) {
            let mut bytes = [0u8; 16];
            for (out, word) in bytes.chunks_exact_mut(4).zip(chunk) {
                out.copy_from_slice(word);
            }
            *round_key = u128::from_le_bytes(bytes);
        }
        Aes128 { round_keys }
    }

    /// Encrypt one block.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut state = u128::from_le_bytes(*block) ^ self.round_keys[0];
        for round_key in &self.round_keys[1..10] {
            state = mix_columns(shift_rows(sub_bytes(state))) ^ round_key;
        }
        state = shift_rows(sub_bytes(state)) ^ self.round_keys[10];
        state.to_le_bytes()
    }
}

/// Multiply in GF(2^128) as GCM defines it, without branching on either
/// operand.
fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for bit in (0..128).rev() {
        z ^= v & ((x >> bit) & 1).wrapping_neg();
        let carry = (v & 1).wrapping_neg();
        v = (v >> 1) ^ (carry & (0xe1 << 120));
    }
    z
}

/// AES-128-GCM under one key.
#[derive(Clone, Debug)]
pub struct Aes128Gcm {
    cipher: Aes128,
    /// The hash key: the encryption of the zero block.
    h: u128,
}

impl Aes128Gcm {
    /// A cipher under `key`.
    #[must_use]
    pub fn new(key: &[u8; 16]) -> Aes128Gcm {
        let cipher = Aes128::new(key);
        let h = u128::from_be_bytes(cipher.encrypt_block(&[0; 16]));
        Aes128Gcm { cipher, h }
    }

    fn counter_block(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        block
    }

    fn apply(&self, nonce: &[u8; 12], data: &mut [u8]) {
        for (chunk, counter) in data.chunks_mut(16).zip(2u32..) {
            let pad = self
                .cipher
                .encrypt_block(&Aes128Gcm::counter_block(nonce, counter));
            for (byte, key) in chunk.iter_mut().zip(pad) {
                *byte ^= key;
            }
        }
    }

    fn absorb(&self, mut y: u128, data: &[u8]) -> u128 {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            y = ghash_mul(y ^ u128::from_be_bytes(block), self.h);
        }
        y
    }

    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
        let mut y = self.absorb(0, aad);
        y = self.absorb(y, ciphertext);
        let lengths = (aad.len() as u128 * 8) << 64 | (ciphertext.len() as u128 * 8);
        y = ghash_mul(y ^ lengths, self.h);
        let mask = self
            .cipher
            .encrypt_block(&Aes128Gcm::counter_block(nonce, 1));
        (y ^ u128::from_be_bytes(mask)).to_be_bytes()
    }

    /// Encrypt the last `buf.len() - start` bytes of `buf` in place and
    /// append the tag. `nonce` must never repeat under one key.
    pub fn seal(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>, start: usize) {
        let message = buf.get_mut(start..).unwrap_or(&mut []);
        self.apply(nonce, message);
        let tag = self.tag(nonce, aad, message);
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
        if !constant_time_eq(&self.tag(nonce, aad, ciphertext), tag) {
            return Err(OpenError);
        }
        self.apply(nonce, ciphertext);
        Ok(ciphertext)
    }
}
