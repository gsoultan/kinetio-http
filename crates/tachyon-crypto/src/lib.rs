//! The cryptographic primitives TLS 1.3 needs, written from scratch with no
//! dependencies and no `unsafe`.
//!
//! **This code has not been audited.** It is tested against published
//! vectors and against other implementations, and secret-dependent
//! branches and table lookups are avoided, but the compiler gives no
//! constant-time guarantee and nobody outside the project has reviewed it.
//! Have it reviewed before trusting it with anything that matters.

#![forbid(unsafe_code)]

pub mod aead;
pub mod aes;
pub mod chacha20;
pub mod der;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod p256;
pub mod pem;
pub mod poly1305;
pub mod random;
pub mod x25519;

/// Compare two byte strings in time that depends only on their lengths.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}
