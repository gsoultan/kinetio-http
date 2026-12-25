//! SHA-1 (RFC 3174), for the WebSocket handshake and nothing else.
//!
//! RFC 6455 uses it as a checksum that shows the server read the request.
//! SHA-1 is broken as a security measure and must not be used as one; it
//! is written here so that WebSocket needs no cryptography library.

const BLOCK: usize = 64;

/// The SHA-1 digest of `data`.
pub(crate) fn digest(data: &[u8]) -> [u8; 20] {
    let mut state = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut blocks = data.chunks_exact(BLOCK);
    for block in &mut blocks {
        compress(&mut state, block);
    }
    // What is left, a one bit, zeros, and the length in bits, which may
    // need a second block.
    let rest = blocks.remainder();
    let bits = (data.len() as u64).wrapping_mul(8).to_be_bytes();
    let padded = if rest.len() < BLOCK - bits.len() {
        BLOCK
    } else {
        2 * BLOCK
    };
    let mut tail = [0; 2 * BLOCK];
    let message = rest.iter().copied().chain([0x80]);
    tail.iter_mut()
        .zip(message)
        .for_each(|(to, from)| *to = from);
    let length = tail.iter_mut().skip(padded - bits.len());
    length.zip(bits).for_each(|(to, from)| *to = from);
    for block in tail.chunks_exact(BLOCK).take(padded / BLOCK) {
        compress(&mut state, block);
    }

    let mut out = [0; 20];
    let bytes = state.into_iter().flat_map(u32::to_be_bytes);
    out.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
    out
}

/// Mix one 64-byte block into `state`.
fn compress(state: &mut [u32; 5], block: &[u8]) {
    // The next sixteen words of the message schedule.
    let mut words = [0u32; 16];
    for (word, bytes) in words.iter_mut().zip(block.chunks_exact(4)) {
        *word = bytes
            .iter()
            .fold(0, |word, &byte| (word << 8) | u32::from(byte));
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for round in 0..80 {
        let (mix, constant) = match round {
            0..20 => ((b & c) | (!b & d), 0x5A82_7999),
            20..40 => (b ^ c ^ d, 0x6ED9_EBA1),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6u32),
        };
        let [word, _, w2, _, _, _, _, _, w8, _, _, _, _, w13, _, _] = words;
        let next = a
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(e)
            .wrapping_add(constant)
            .wrapping_add(word);
        (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        words.rotate_left(1);
        let [.., last] = &mut words;
        *last = (w13 ^ w8 ^ w2 ^ word).rotate_left(1);
    }
    for (total, value) in state.iter_mut().zip([a, b, c, d, e]) {
        *total = total.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::digest;

    fn hex(data: &[u8]) -> String {
        digest(data).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn published_vectors() {
        // FIPS 180-2 appendix A, and the empty message.
        for (message, expected) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ] {
            assert_eq!(hex(message.as_bytes()), expected, "{message}");
        }
        assert_eq!(
            hex(&vec![b'a'; 1_000_000]),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
    }

    /// Each length around the points where the padding changes shape,
    /// against digests computed by OpenSSL.
    #[test]
    fn padding_boundaries() {
        for (length, expected) in [
            (55, "cef734ba81a024479e09eb5a75b6ddae62e6abf1"),
            (56, "901305367c259952f4e7af8323f480d59f81335b"),
            (60, "06ced2e070e58c2c4ed9f2b8cb890f0c512ce60d"),
            (63, "0ddc4e0cccd9a12850deb5abb0853a4425559fec"),
            (64, "bb2fa3ee7afb9f54c6dfb5d021f14b1ffe40c163"),
            (65, "78c741ddc482e4cdf8c474a0876347a0905b6233"),
            (119, "4300320394f7ee239bcdce7d3b8bcee173a0cd5c"),
            (120, "ceb2821639c4b6dcb10bce0e522ca2e608ce056d"),
            (128, "150fa3fbdc899bd0b8f95a9fb6027f564d953762"),
        ] {
            assert_eq!(hex(&vec![b'x'; length]), expected, "{length} bytes");
        }
    }
}
