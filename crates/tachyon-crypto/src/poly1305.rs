//! The Poly1305 one-time authenticator (RFC 8439).

// Every index is a constant within a fixed-size array.
#![allow(clippy::indexing_slicing)]

const MASK: u32 = 0x03ff_ffff;

/// A Poly1305 computation in progress. The key must be used for one
/// message only.
#[derive(Clone, Debug)]
pub struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    filled: usize,
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl Poly1305 {
    /// Start under a one-time `key`.
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Poly1305 {
        let (t0, t1, t2, t3) = (
            le32(&key[0..]),
            le32(&key[4..]),
            le32(&key[8..]),
            le32(&key[12..]),
        );
        Poly1305 {
            r: [
                t0 & 0x03ff_ffff,
                ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03,
                ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff,
                ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff,
                (t3 >> 8) & 0x000f_ffff,
            ],
            h: [0; 5],
            pad: [
                le32(&key[16..]),
                le32(&key[20..]),
                le32(&key[24..]),
                le32(&key[28..]),
            ],
            buf: [0; 16],
            filled: 0,
        }
    }

    fn block(&mut self, block: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let (t0, t1, t2, t3) = (
            le32(&block[0..]),
            le32(&block[4..]),
            le32(&block[8..]),
            le32(&block[12..]),
        );

        let h0 = u64::from(self.h[0] + (t0 & MASK));
        let h1 = u64::from(self.h[1] + (((t0 >> 26) | (t1 << 6)) & MASK));
        let h2 = u64::from(self.h[2] + (((t1 >> 20) | (t2 << 12)) & MASK));
        let h3 = u64::from(self.h[3] + (((t2 >> 14) | (t3 << 18)) & MASK));
        let h4 = u64::from(self.h[4] + ((t3 >> 8) | hibit));

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mask = u64::from(MASK);
        d1 += d0 >> 26;
        d2 += d1 >> 26;
        d3 += d2 >> 26;
        d4 += d3 >> 26;
        let mut n0 = (d0 & mask) + (d4 >> 26) * 5;
        let n1 = (d1 & mask) + (n0 >> 26);
        n0 &= mask;
        // Each value is below 2^27 after the carries, so the casts keep it.
        self.h = [
            n0 as u32,
            n1 as u32,
            (d2 & mask) as u32,
            (d3 & mask) as u32,
            (d4 & mask) as u32,
        ];
    }

    /// Absorb `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.filled > 0 {
            let take = (16 - self.filled).min(data.len());
            let (head, rest) = data.split_at(take);
            self.buf[self.filled..self.filled + take].copy_from_slice(head);
            self.filled += take;
            data = rest;
            if self.filled < 16 {
                return;
            }
            let block = self.buf;
            self.block(&block, 1 << 24);
            self.filled = 0;
        }
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.block(&block, 1 << 24);
        }
        let rest = chunks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }

    /// Absorb zeros up to the next multiple of 16 bytes, as the AEAD
    /// construction requires between its parts.
    pub fn pad16(&mut self) {
        if self.filled > 0 {
            let zeros = [0u8; 16];
            self.update(&zeros[self.filled..]);
        }
    }

    /// Produce the tag.
    #[must_use]
    pub fn finish(mut self) -> [u8; 16] {
        if self.filled > 0 {
            let mut block = [0u8; 16];
            block[..self.filled].copy_from_slice(&self.buf[..self.filled]);
            block[self.filled] = 1;
            self.block(&block, 0);
        }
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= MASK;
        h2 += c;
        c = h2 >> 26;
        h2 &= MASK;
        h3 += c;
        c = h3 >> 26;
        h3 &= MASK;
        h4 += c;
        c = h4 >> 26;
        h4 &= MASK;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK;
        h1 += c;

        // g = h - (2^130 - 5); keep g if that did not go negative.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= MASK;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= MASK;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= MASK;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= MASK;
        let g4 = (h4 + c).wrapping_sub(1 << 26);
        let keep_g = (g4 >> 31).wrapping_sub(1);
        let keep_h = !keep_g;
        h0 = (h0 & keep_h) | (g0 & keep_g);
        h1 = (h1 & keep_h) | (g1 & keep_g);
        h2 = (h2 & keep_h) | (g2 & keep_g);
        h3 = (h3 & keep_h) | (g3 & keep_g);
        h4 = (h4 & keep_h) | (g4 & keep_g);

        let words = [
            h0 | (h1 << 26),
            (h1 >> 6) | (h2 << 20),
            (h2 >> 12) | (h3 << 14),
            (h3 >> 18) | (h4 << 8),
        ];
        let mut out = [0u8; 16];
        let mut carry = 0u64;
        for ((chunk, word), pad) in out.chunks_exact_mut(4).zip(words).zip(self.pad) {
            let sum = u64::from(word) + u64::from(pad) + carry;
            chunk.copy_from_slice(&(sum as u32).to_le_bytes());
            carry = sum >> 32;
        }
        out
    }
}
