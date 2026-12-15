//! X25519 Diffie-Hellman (RFC 7748).

// Every index is a constant or a loop counter within a fixed-size array.
#![allow(clippy::indexing_slicing)]

const MASK: u64 = (1 << 51) - 1;

/// An element of GF(2^255 - 19) in five 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Fe = Fe([0; 5]);
    const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    fn from_bytes(bytes: &[u8; 32]) -> Fe {
        let mut l = [0u64; 4];
        for (word, chunk) in l.iter_mut().zip(bytes.chunks_exact(8)) {
            let mut le = [0u8; 8];
            le.copy_from_slice(chunk);
            *word = u64::from_le_bytes(le);
        }
        // The top bit of the input is ignored, as the RFC requires.
        Fe([
            l[0] & MASK,
            ((l[0] >> 51) | (l[1] << 13)) & MASK,
            ((l[1] >> 38) | (l[2] << 26)) & MASK,
            ((l[2] >> 25) | (l[3] << 39)) & MASK,
            (l[3] >> 12) & MASK,
        ])
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        // Two weak passes bring every limb under 2^51 plus a tiny excess.
        for _ in 0..2 {
            let mut carry = 0;
            for limb in &mut h {
                *limb += carry;
                carry = *limb >> 51;
                *limb &= MASK;
            }
            h[0] += carry * 19;
        }
        // q is 1 exactly when h >= p; adding 19q and dropping bit 255
        // subtracts p in that case.
        let mut q = (h[0] + 19) >> 51;
        for limb in &h[1..] {
            q = (limb + q) >> 51;
        }
        h[0] += 19 * q;
        let mut carry = 0;
        for limb in &mut h {
            *limb += carry;
            carry = *limb >> 51;
            *limb &= MASK;
        }
        let words = [
            h[0] | (h[1] << 51),
            (h[1] >> 13) | (h[2] << 38),
            (h[2] >> 26) | (h[3] << 25),
            (h[3] >> 39) | (h[4] << 12),
        ];
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(8).zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn add(self, other: Fe) -> Fe {
        let mut out = self.0;
        for (o, b) in out.iter_mut().zip(other.0) {
            *o += b;
        }
        Fe(out)
    }

    /// `self - other`, adding 2p first so no limb goes negative.
    fn sub(self, other: Fe) -> Fe {
        const TWO_P: [u64; 5] = [
            0x000f_ffff_ffff_ffda,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
            0x000f_ffff_ffff_fffe,
        ];
        let mut out = self.0;
        for ((o, b), p) in out.iter_mut().zip(other.0).zip(TWO_P) {
            *o = *o + p - b;
        }
        Fe(out)
    }

    fn reduce(c: [u128; 5]) -> Fe {
        let mask = u128::from(MASK);
        let [c0, mut c1, mut c2, mut c3, mut c4] = c;
        c1 += c0 >> 51;
        c2 += c1 >> 51;
        c3 += c2 >> 51;
        c4 += c3 >> 51;
        let low = (c0 & mask) + (c4 >> 51) * 19;
        // Every value is masked to 51 bits or is a small carry on top.
        Fe([
            (low & mask) as u64,
            ((c1 & mask) + (low >> 51)) as u64,
            (c2 & mask) as u64,
            (c3 & mask) as u64,
            (c4 & mask) as u64,
        ])
    }

    fn mul(self, other: Fe) -> Fe {
        let [a0, a1, a2, a3, a4] = self.0.map(u128::from);
        let [b0, b1, b2, b3, b4] = other.0.map(u128::from);
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);
        Fe::reduce([
            a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19,
            a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19,
            a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19,
            a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19,
            a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0,
        ])
    }

    fn square(self) -> Fe {
        self.mul(self)
    }

    fn square_times(self, n: u32) -> Fe {
        let mut out = self;
        for _ in 0..n {
            out = out.square();
        }
        out
    }

    fn mul_small(self, k: u64) -> Fe {
        Fe::reduce(self.0.map(|limb| u128::from(limb) * u128::from(k)))
    }

    /// `self^(p - 2)`, the inverse (or zero for zero).
    fn invert(self) -> Fe {
        let z2 = self.square();
        let z9 = z2.square_times(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.square_times(5).mul(z_5_0);
        let z_20_0 = z_10_0.square_times(10).mul(z_10_0);
        let z_40_0 = z_20_0.square_times(20).mul(z_20_0);
        let z_50_0 = z_40_0.square_times(10).mul(z_10_0);
        let z_100_0 = z_50_0.square_times(50).mul(z_50_0);
        let z_200_0 = z_100_0.square_times(100).mul(z_100_0);
        let z_250_0 = z_200_0.square_times(50).mul(z_50_0);
        z_250_0.square_times(5).mul(z11)
    }

    /// Swap `a` and `b` when `swap` is 1, without branching on it.
    fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        let mask = 0u64.wrapping_sub(swap);
        for (x, y) in a.0.iter_mut().zip(&mut b.0) {
            let t = mask & (*x ^ *y);
            *x ^= t;
            *y ^= t;
        }
    }
}

/// The base point: u = 9.
pub const BASE_POINT: [u8; 32] = {
    let mut point = [0u8; 32];
    point[0] = 9;
    point
};

/// Multiply the point with u-coordinate `point` by `scalar`.
///
/// Returns `None` when the result is all zeros, which happens only for
/// low-order points that a peer must not send; callers abort the
/// handshake.
#[must_use]
pub fn x25519(scalar: &[u8; 32], point: &[u8; 32]) -> Option<[u8; 32]> {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x1 = Fe::from_bytes(point);
    let (mut x2, mut z2, mut x3, mut z3) = (Fe::ONE, Fe::ZERO, x1, Fe::ONE);
    let mut swap = 0;
    for t in (0..255).rev() {
        let bit = u64::from((k[t / 8] >> (t % 8)) & 1);
        swap ^= bit;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = bit;

        let a = x2.add(z2);
        let aa = a.square();
        let b = x2.sub(z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121_665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);

    let out = x2.mul(z2.invert()).to_bytes();
    let all = out.iter().fold(0u8, |acc, byte| acc | byte);
    (std::hint::black_box(all) != 0).then_some(out)
}

/// The public key for `secret`.
#[must_use]
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    // The base point has prime order, so the result is never zero.
    x25519(secret, &BASE_POINT).unwrap_or([0; 32])
}
