//! HKDF (RFC 5869) and the TLS 1.3 `HKDF-Expand-Label` (RFC 8446, 7.1).

use crate::hash::Hash;
use crate::hmac::Hmac;

/// `HKDF-Extract`: concentrate `ikm` into a pseudorandom key.
#[must_use]
pub fn extract<H: Hash>(salt: &[u8], ikm: &[u8]) -> H::Digest {
    Hmac::<H>::mac(salt, ikm)
}

/// `HKDF-Expand`: fill `out` from the pseudorandom key `prk` and `info`.
///
/// `out` may be at most 255 hash outputs long; anything beyond that is
/// left untouched, and TLS never asks for it.
pub fn expand<H: Hash>(prk: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let mut previous = H::Digest::default();
    let mut have_previous = false;
    for (counter, chunk) in (1..=255u8).zip(out.chunks_mut(H::OUTPUT)) {
        let mut hmac = Hmac::<H>::new(prk);
        if have_previous {
            hmac.update(previous.as_ref());
        }
        for part in info {
            hmac.update(part);
        }
        hmac.update(&[counter]);
        previous = hmac.finish();
        have_previous = true;
        for (o, p) in chunk.iter_mut().zip(previous.as_ref()) {
            *o = *p;
        }
    }
}

/// TLS 1.3 `HKDF-Expand-Label(secret, label, context, out.len())`.
/// `label` is given without its `"tls13 "` prefix.
pub fn expand_label<H: Hash>(secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) {
    // Lengths here are protocol constants far below these casts' limits.
    let length = (out.len() as u16).to_be_bytes();
    let label_len = [(6 + label.len()) as u8];
    let context_len = [context.len() as u8];
    expand::<H>(
        secret,
        &[&length, &label_len, b"tls13 ", label, &context_len, context],
        out,
    );
}
