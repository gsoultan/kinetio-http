//! The NIST P-256 curve and ECDSA over it (FIPS 186-5, RFC 6979).
//!
//! Signing is written to run in time that does not depend on the private
//! key or the nonce: field and scalar arithmetic use masks in place of
//! branches, points are added with the complete formulas of Renes,
//! Costello and Batina (which have no special cases), and scalar
//! multiplication does the same work for every bit. Verification handles
//! only public values and makes no such effort.

// Every index is a constant or a loop counter within a fixed-size array.
#![allow(clippy::indexing_slicing)]

use crate::hash::{Hash, Sha256};
use crate::hmac::Hmac;

/// A 256-bit number, least significant limb first.
type U256 = [u64; 4];

const fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let wide = a as u128 + b as u128 + carry as u128;
    (wide as u64, (wide >> 64) as u64)
}

const fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let wide = (a as u128).wrapping_sub(b as u128 + borrow as u128);
    (wide as u64, ((wide >> 64) as u64) & 1)
}

/// `a + b * c + carry` as (low, high).
const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let wide = a as u128 + (b as u128) * (c as u128) + carry as u128;
    (wide as u64, (wide >> 64) as u64)
}

const fn add_wide(a: &U256, b: &U256) -> (U256, u64) {
    let (r0, c) = adc(a[0], b[0], 0);
    let (r1, c) = adc(a[1], b[1], c);
    let (r2, c) = adc(a[2], b[2], c);
    let (r3, c) = adc(a[3], b[3], c);
    ([r0, r1, r2, r3], c)
}

const fn sub_wide(a: &U256, b: &U256) -> (U256, u64) {
    let (r0, c) = sbb(a[0], b[0], 0);
    let (r1, c) = sbb(a[1], b[1], c);
    let (r2, c) = sbb(a[2], b[2], c);
    let (r3, c) = sbb(a[3], b[3], c);
    ([r0, r1, r2, r3], c)
}

/// `a` where `mask` is all ones, `b` where it is zero.
const fn select(mask: u64, a: &U256, b: &U256) -> U256 {
    [
        (a[0] & mask) | (b[0] & !mask),
        (a[1] & mask) | (b[1] & !mask),
        (a[2] & mask) | (b[2] & !mask),
        (a[3] & mask) | (b[3] & !mask),
    ]
}

/// An odd modulus with what Montgomery arithmetic needs precomputed.
struct Modulus {
    m: U256,
    /// `-m^-1 mod 2^64`.
    n0: u64,
    /// `2^256 mod m`: one, in Montgomery form.
    one: U256,
    /// `2^512 mod m`: multiplying by it converts into Montgomery form.
    r2: U256,
}

impl Modulus {
    const fn new(m: U256) -> Modulus {
        // Newton's iteration doubles the correct low bits each round.
        let mut inv = 1u64;
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
            i += 1;
        }
        let mut modulus = Modulus {
            m,
            n0: inv.wrapping_neg(),
            one: [0; 4],
            r2: [0; 4],
        };
        // Double 1 to reach 2^256 and then 2^512, reducing as we go.
        let mut x = [1, 0, 0, 0];
        let mut i = 0;
        while i < 512 {
            x = modulus.add(&x, &x);
            i += 1;
            if i == 256 {
                modulus.one = x;
            }
        }
        modulus.r2 = x;
        modulus
    }

    /// `a + b mod m` for `a, b < m`.
    const fn add(&self, a: &U256, b: &U256) -> U256 {
        let (sum, carry) = add_wide(a, b);
        let (reduced, borrow) = sub_wide(&sum, &self.m);
        // Keep the subtraction if the sum overflowed or was at least m.
        let keep = (carry | (borrow ^ 1)).wrapping_neg();
        select(keep, &reduced, &sum)
    }

    /// `a - b mod m` for `a, b < m`.
    const fn sub(&self, a: &U256, b: &U256) -> U256 {
        let (diff, borrow) = sub_wide(a, b);
        let (fixed, _) = add_wide(&diff, &self.m);
        select(borrow.wrapping_neg(), &fixed, &diff)
    }

    /// Montgomery product: `a * b / 2^256 mod m`.
    const fn mul(&self, a: &U256, b: &U256) -> U256 {
        let m = &self.m;
        let mut t = [0u64; 6];
        let mut i = 0;
        while i < 4 {
            let (t0, c) = mac(t[0], a[0], b[i], 0);
            let (t1, c) = mac(t[1], a[1], b[i], c);
            let (t2, c) = mac(t[2], a[2], b[i], c);
            let (t3, c) = mac(t[3], a[3], b[i], c);
            let (t4, t5) = adc(t[4], c, 0);

            let q = t0.wrapping_mul(self.n0);
            let (_, c) = mac(t0, q, m[0], 0);
            let (r0, c) = mac(t1, q, m[1], c);
            let (r1, c) = mac(t2, q, m[2], c);
            let (r2, c) = mac(t3, q, m[3], c);
            let (r3, c) = adc(t4, c, 0);
            t = [r0, r1, r2, r3, t5 + c, 0];
            i += 1;
        }
        let value = [t[0], t[1], t[2], t[3]];
        let (reduced, borrow) = sub_wide(&value, m);
        let keep = (t[4] | (borrow ^ 1)).wrapping_neg();
        select(keep, &reduced, &value)
    }

    const fn encode(&self, a: &U256) -> U256 {
        self.mul(a, &self.r2)
    }

    const fn decode(&self, a: &U256) -> U256 {
        self.mul(a, &[1, 0, 0, 0])
    }

    /// `a^(m - 2)`: the inverse for a prime modulus (zero for zero). The
    /// exponent is public, so branching on its bits leaks nothing.
    fn invert(&self, a: &U256) -> U256 {
        let (exponent, _) = sub_wide(&self.m, &[2, 0, 0, 0]);
        let mut out = self.one;
        for bit in (0..256).rev() {
            out = self.mul(&out, &out);
            if (exponent[bit / 64] >> (bit % 64)) & 1 == 1 {
                out = self.mul(&out, a);
            }
        }
        out
    }

    /// Reduce any 256-bit value; one subtraction is enough because both
    /// moduli are above 2^255.
    const fn reduce(&self, a: &U256) -> U256 {
        let (reduced, borrow) = sub_wide(a, &self.m);
        select(borrow.wrapping_neg(), a, &reduced)
    }
}

/// The field prime.
static P: Modulus = Modulus::new([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
]);

/// The order of the base point.
static N: Modulus = Modulus::new([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);

const B: U256 = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];
const GX: U256 = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const GY: U256 = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

fn from_be(bytes: &[u8; 32]) -> U256 {
    let mut out = [0u64; 4];
    for (limb, chunk) in out.iter_mut().rev().zip(bytes.chunks_exact(8)) {
        let mut be = [0u8; 8];
        be.copy_from_slice(chunk);
        *limb = u64::from_be_bytes(be);
    }
    out
}

fn to_be(value: &U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(value.iter().rev()) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn is_zero(a: &U256) -> bool {
    std::hint::black_box(a[0] | a[1] | a[2] | a[3]) == 0
}

/// Whether `a < b`. Used on public values, and on nonce candidates whose
/// rejection reveals nothing about the nonce finally used.
fn less_than(a: &U256, b: &U256) -> bool {
    sub_wide(a, b).1 == 1
}

/// A point in projective coordinates, each in Montgomery form. The point
/// at infinity is (0 : 1 : 0).
#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
}

impl Point {
    fn identity() -> Point {
        Point {
            x: [0; 4],
            y: P.one,
            z: [0; 4],
        }
    }

    fn generator() -> Point {
        Point {
            x: P.encode(&GX),
            y: P.encode(&GY),
            z: P.one,
        }
    }

    /// The point with affine coordinates `(x, y)`, if it is on the curve.
    fn from_affine(x: &U256, y: &U256) -> Option<Point> {
        if !less_than(x, &P.m) || !less_than(y, &P.m) {
            return None;
        }
        let (x, y) = (P.encode(x), P.encode(y));
        // y^2 = x^3 - 3x + b
        let x3 = P.mul(&P.mul(&x, &x), &x);
        let three_x = P.add(&P.add(&x, &x), &x);
        let rhs = P.add(&P.sub(&x3, &three_x), &P.encode(&B));
        (P.mul(&y, &y) == rhs).then_some(Point { x, y, z: P.one })
    }

    /// The affine x-coordinate, or `None` for the point at infinity.
    fn affine_x(&self) -> Option<U256> {
        if is_zero(&self.z) {
            return None;
        }
        Some(P.decode(&P.mul(&self.x, &P.invert(&self.z))))
    }

    fn affine(&self) -> Option<(U256, U256)> {
        if is_zero(&self.z) {
            return None;
        }
        let z_inv = P.invert(&self.z);
        Some((
            P.decode(&P.mul(&self.x, &z_inv)),
            P.decode(&P.mul(&self.y, &z_inv)),
        ))
    }

    /// Complete addition for a curve with a = -3: correct for every pair
    /// of points, including equal ones and the point at infinity.
    fn add(&self, other: &Point) -> Point {
        let triple = |v: &U256| P.add(&P.add(v, v), v);
        let b3 = triple(&P.encode(&B));

        let x1x2 = P.mul(&self.x, &other.x);
        let y1y2 = P.mul(&self.y, &other.y);
        let z1z2 = P.mul(&self.z, &other.z);
        let xy = P.add(&P.mul(&self.x, &other.y), &P.mul(&other.x, &self.y));
        let xz = P.add(&P.mul(&self.x, &other.z), &P.mul(&other.x, &self.z));
        let yz = P.add(&P.mul(&self.y, &other.z), &P.mul(&other.y, &self.z));

        let xz3 = triple(&xz);
        let bz = P.mul(&b3, &z1z2);
        // u = y1y2 + 3xz - 3b z1z2 and v = y1y2 - 3xz + 3b z1z2
        let u = P.sub(&P.add(&y1y2, &xz3), &bz);
        let v = P.add(&P.sub(&y1y2, &xz3), &bz);
        // w = -3 x1x2 + 3b xz - 9 z1z2 and s = 3 x1x2 - 3 z1z2
        let x3 = triple(&x1x2);
        let z3 = triple(&z1z2);
        let w = P.sub(&P.sub(&P.mul(&b3, &xz), &x3), &triple(&z3));
        let s = P.sub(&x3, &z3);

        Point {
            x: P.sub(&P.mul(&xy, &u), &P.mul(&yz, &w)),
            y: P.add(&P.mul(&v, &u), &P.mul(&s, &w)),
            z: P.add(&P.mul(&yz, &v), &P.mul(&xy, &s)),
        }
    }

    fn select(mask: u64, a: &Point, b: &Point) -> Point {
        Point {
            x: select(mask, &a.x, &b.x),
            y: select(mask, &a.y, &b.y),
            z: select(mask, &a.z, &b.z),
        }
    }

    /// `scalar * self`, doing the same operations whatever the scalar.
    fn mul(&self, scalar: &U256) -> Point {
        let mut out = Point::identity();
        for bit in (0..256).rev() {
            out = out.add(&out);
            let sum = out.add(self);
            let mask = ((scalar[bit / 64] >> (bit % 64)) & 1).wrapping_neg();
            out = Point::select(mask, &sum, &out);
        }
        out
    }
}

/// An ECDSA signature: the pair (r, s), each 32 bytes big-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The x-coordinate of the nonce point, modulo the group order.
    pub r: [u8; 32],
    /// The proof value.
    pub s: [u8; 32],
}

fn der_integer(value: &[u8; 32], out: &mut Vec<u8>) {
    let skip = value.iter().take_while(|&&b| b == 0).count().min(31);
    let digits = &value[skip..];
    // A leading zero keeps a value with its top bit set positive.
    let pad = usize::from(digits[0] & 0x80 != 0);
    out.push(0x02);
    out.push((digits.len() + pad) as u8);
    if pad == 1 {
        out.push(0);
    }
    out.extend_from_slice(digits);
}

impl Signature {
    /// Append the DER encoding (`SEQUENCE { r INTEGER, s INTEGER }`), the
    /// form TLS and X.509 carry.
    pub fn write_der(&self, out: &mut Vec<u8>) {
        let mut body = Vec::with_capacity(70);
        der_integer(&self.r, &mut body);
        der_integer(&self.s, &mut body);
        out.push(0x30);
        // Two integers of at most 33 bytes each: the length fits one byte.
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
    }

    /// Parse a DER signature.
    #[must_use]
    pub fn from_der(der: &[u8]) -> Option<Signature> {
        let mut reader = crate::der::Reader::new(der);
        let mut sequence = reader.sequence().ok()?;
        let r = sequence.unsigned_integer().ok()?;
        let s = sequence.unsigned_integer().ok()?;
        if !sequence.is_empty() || !reader.is_empty() {
            return None;
        }
        let fit = |digits: &[u8]| {
            let mut out = [0u8; 32];
            let start = 32usize.checked_sub(digits.len())?;
            out[start..].copy_from_slice(digits);
            Some(out)
        };
        Some(Signature {
            r: fit(r)?,
            s: fit(s)?,
        })
    }
}

/// A P-256 private key.
#[derive(Clone)]
pub struct SigningKey {
    /// The secret scalar, not in Montgomery form.
    d: U256,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey")
    }
}

impl SigningKey {
    /// A key from its 32-byte big-endian scalar, if it is in range.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<SigningKey> {
        let d = from_be(bytes);
        (!is_zero(&d) && less_than(&d, &N.m)).then_some(SigningKey { d })
    }

    /// The matching public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let (x, y) = Point::generator()
            .mul(&self.d)
            .affine()
            .unwrap_or(([0; 4], [0; 4]));
        VerifyingKey { x, y }
    }

    /// Sign the SHA-256 digest of `message`. The nonce is derived from
    /// the key and the message as in RFC 6979, so signing needs no random
    /// numbers and cannot be broken by a bad generator.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.sign_digest(&Sha256::digest(message))
    }

    /// Sign a digest computed elsewhere.
    #[must_use]
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Signature {
        let z = N.reduce(&from_be(digest));
        let key = to_be(&self.d);
        let reduced_digest = to_be(&z);

        // RFC 6979, section 3.2.
        let mut v = [1u8; 32];
        let mut k = [0u8; 32];
        for separator in [0u8, 1] {
            let mut mac = Hmac::<Sha256>::new(&k);
            mac.update(&v);
            mac.update(&[separator]);
            mac.update(&key);
            mac.update(&reduced_digest);
            k = mac.finish();
            v = Hmac::<Sha256>::mac(&k, &v);
        }
        loop {
            v = Hmac::<Sha256>::mac(&k, &v);
            let nonce = from_be(&v);
            if !is_zero(&nonce) && less_than(&nonce, &N.m) {
                if let Some(signature) = self.sign_with_nonce(&z, &nonce) {
                    return signature;
                }
            }
            let mut mac = Hmac::<Sha256>::new(&k);
            mac.update(&v);
            mac.update(&[0]);
            k = mac.finish();
            v = Hmac::<Sha256>::mac(&k, &v);
        }
    }

    fn sign_with_nonce(&self, z: &U256, nonce: &U256) -> Option<Signature> {
        let x = Point::generator().mul(nonce).affine_x()?;
        let r = N.reduce(&x);
        // s = k^-1 (z + r d), computed in Montgomery form.
        let r_mont = N.encode(&r);
        let rd = N.mul(&r_mont, &N.encode(&self.d));
        let sum = N.add(&N.encode(z), &rd);
        let s = N.decode(&N.mul(&N.invert(&N.encode(nonce)), &sum));
        (!is_zero(&r) && !is_zero(&s)).then(|| Signature {
            r: to_be(&r),
            s: to_be(&s),
        })
    }
}

/// A P-256 public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyingKey {
    x: U256,
    y: U256,
}

impl VerifyingKey {
    /// A key from its uncompressed SEC1 encoding: `04 || x || y`.
    #[must_use]
    pub fn from_sec1(bytes: &[u8]) -> Option<VerifyingKey> {
        let (&[4], rest) = bytes.split_first_chunk::<1>()? else {
            return None;
        };
        let (x, y) = rest.split_first_chunk::<32>()?;
        let y: &[u8; 32] = y.try_into().ok()?;
        let (x, y) = (from_be(x), from_be(y));
        Point::from_affine(&x, &y)?;
        Some(VerifyingKey { x, y })
    }

    /// The uncompressed SEC1 encoding: `04 || x || y`.
    #[must_use]
    pub fn to_sec1(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 4;
        out[1..33].copy_from_slice(&to_be(&self.x));
        out[33..].copy_from_slice(&to_be(&self.y));
        out
    }

    /// Whether `signature` is valid for the SHA-256 digest of `message`.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &Signature) -> bool {
        self.verify_digest(&Sha256::digest(message), signature)
    }

    /// Whether `signature` is valid for `digest`.
    #[must_use]
    pub fn verify_digest(&self, digest: &[u8; 32], signature: &Signature) -> bool {
        let (r, s) = (from_be(&signature.r), from_be(&signature.s));
        let in_range = |v: &U256| !is_zero(v) && less_than(v, &N.m);
        if !in_range(&r) || !in_range(&s) {
            return false;
        }
        let Some(key) = Point::from_affine(&self.x, &self.y) else {
            return false;
        };
        let z = N.encode(&N.reduce(&from_be(digest)));
        let s_inv = N.invert(&N.encode(&s));
        let u1 = N.decode(&N.mul(&z, &s_inv));
        let u2 = N.decode(&N.mul(&N.encode(&r), &s_inv));
        let point = Point::generator().mul(&u1).add(&key.mul(&u2));
        point.affine_x().is_some_and(|x| N.reduce(&x) == r)
    }
}

/// A private key file could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The file is not PEM, or holds no private key block.
    NoKey,
    /// The key is malformed.
    Malformed,
    /// The key is of another kind (RSA, Ed25519, another curve). Only
    /// ECDSA P-256 keys are supported.
    Unsupported,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyError::NoKey => "no private key found",
            KeyError::Malformed => "malformed private key",
            KeyError::Unsupported => "unsupported key type: only ECDSA P-256 is supported",
        })
    }
}

impl std::error::Error for KeyError {}

impl From<crate::der::DerError> for KeyError {
    fn from(_: crate::der::DerError) -> KeyError {
        KeyError::Malformed
    }
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

impl SigningKey {
    /// Read a key from PEM text: a PKCS#8 `PRIVATE KEY` block or a SEC1
    /// `EC PRIVATE KEY` block.
    ///
    /// # Errors
    /// If there is no such block, or the key is malformed or not P-256.
    pub fn from_pem(text: &str) -> Result<SigningKey, KeyError> {
        let blocks = crate::pem::parse(text).map_err(|_| KeyError::NoKey)?;
        for block in &blocks {
            match block.label.as_str() {
                "PRIVATE KEY" => return SigningKey::from_pkcs8_der(&block.data),
                "EC PRIVATE KEY" => return SigningKey::from_sec1_der(&block.data),
                "RSA PRIVATE KEY" | "ENCRYPTED PRIVATE KEY" => return Err(KeyError::Unsupported),
                _ => {}
            }
        }
        Err(KeyError::NoKey)
    }

    /// Read a key from PKCS#8 DER (RFC 5958).
    ///
    /// # Errors
    /// If the key is malformed or not P-256.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<SigningKey, KeyError> {
        use crate::der::{tag, Reader};
        let mut info = Reader::new(der).sequence()?;
        info.expect(tag::INTEGER)?;
        let mut algorithm = info.sequence()?;
        if algorithm.expect(tag::OID)? != OID_EC_PUBLIC_KEY {
            return Err(KeyError::Unsupported);
        }
        if algorithm.expect(tag::OID)? != OID_PRIME256V1 {
            return Err(KeyError::Unsupported);
        }
        SigningKey::from_sec1_der(info.expect(tag::OCTET_STRING)?)
    }

    /// Read a key from SEC1 `ECPrivateKey` DER (RFC 5915).
    ///
    /// # Errors
    /// If the key is malformed or not P-256.
    pub fn from_sec1_der(der: &[u8]) -> Result<SigningKey, KeyError> {
        use crate::der::{tag, Reader};
        let mut key = Reader::new(der).sequence()?;
        if key.expect(tag::INTEGER)? != [1] {
            return Err(KeyError::Malformed);
        }
        let scalar = key.expect(tag::OCTET_STRING)?;
        // The curve, when named here, must be ours. Context tag [0].
        if key.peek_tag() == Some(0xa0) {
            let (_, parameters) = key.any()?;
            if Reader::new(parameters).expect(tag::OID)? != OID_PRIME256V1 {
                return Err(KeyError::Unsupported);
            }
        }
        let scalar: &[u8; 32] = scalar.try_into().map_err(|_| KeyError::Unsupported)?;
        SigningKey::from_bytes(scalar).ok_or(KeyError::Malformed)
    }
}
