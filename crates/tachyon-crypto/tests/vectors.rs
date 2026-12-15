//! Every primitive against vectors produced by other implementations
//! (see `generate_vectors.py`), plus vectors from the RFCs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tachyon_crypto::aead::ChaCha20Poly1305;
use tachyon_crypto::hash::{Hash, Sha256, Sha384, Sha512};
use tachyon_crypto::hmac::Hmac;
use tachyon_crypto::x25519::{public_key, x25519};
use tachyon_crypto::{constant_time_eq, hkdf};

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().unwrap()
}

/// Hash in uneven pieces, to exercise the buffering.
fn chunked<H: Hash>(data: &[u8]) -> H::Digest {
    let mut hash = H::new();
    let mut rest = data;
    let mut step = 1;
    while !rest.is_empty() {
        let (head, tail) = rest.split_at(step.min(rest.len()));
        hash.update(head);
        rest = tail;
        step = step * 3 % 131 + 1;
    }
    hash.finish()
}

fn hkdf_case<H: Hash>(f: &[Vec<u8>]) {
    let prk = hkdf::extract::<H>(&f[0], &f[1]);
    let mut out = vec![0u8; f[3].len()];
    hkdf::expand::<H>(prk.as_ref(), &[&f[2]], &mut out);
    assert_eq!(out, f[3]);
}

#[test]
fn differential_vectors() {
    let mut counts = std::collections::BTreeMap::new();
    for line in include_str!("vectors.txt").lines() {
        let mut parts = line.split(' ');
        let kind = parts.next().unwrap();
        let f: Vec<Vec<u8>> = parts.map(unhex).collect();
        *counts.entry(kind).or_insert(0) += 1;
        match kind {
            "sha256" => {
                assert_eq!(Sha256::digest(&f[0]).as_ref(), f[1]);
                assert_eq!(chunked::<Sha256>(&f[0]).as_ref(), f[1]);
            }
            "sha384" => {
                assert_eq!(Sha384::digest(&f[0]).as_ref(), f[1]);
                assert_eq!(chunked::<Sha384>(&f[0]).as_ref(), f[1]);
            }
            "sha512" => {
                assert_eq!(Sha512::digest(&f[0]).as_ref(), f[1]);
                assert_eq!(chunked::<Sha512>(&f[0]).as_ref(), f[1]);
            }
            "hmac256" => assert_eq!(Hmac::<Sha256>::mac(&f[0], &f[1]).as_ref(), f[2]),
            "hmac384" => assert_eq!(Hmac::<Sha384>::mac(&f[0], &f[1]).as_ref(), f[2]),
            "hkdf256" => hkdf_case::<Sha256>(&f),
            "hkdf384" => hkdf_case::<Sha384>(&f),
            "chacha20poly1305" => {
                let cipher = ChaCha20Poly1305::new(&array(&f[0]));
                let nonce = array(&f[1]);
                let mut buf = b"prefix".to_vec();
                buf.extend_from_slice(&f[3]);
                cipher.seal(&nonce, &f[2], &mut buf, 6);
                assert_eq!(&buf[..6], b"prefix");
                assert_eq!(&buf[6..], f[4]);

                let mut sealed = f[4].clone();
                assert_eq!(cipher.open(&nonce, &f[2], &mut sealed).unwrap(), f[3]);

                // Any single flipped bit, in the ciphertext, tag or
                // associated data, must be rejected.
                for bit in [0, f[4].len() * 4, f[4].len() * 8 - 1] {
                    let mut forged = f[4].clone();
                    forged[bit / 8] ^= 1 << (bit % 8);
                    let before = forged.clone();
                    assert!(cipher.open(&nonce, &f[2], &mut forged).is_err());
                    assert_eq!(forged, before);
                }
                let mut aad = f[2].clone();
                aad.push(0);
                assert!(cipher.open(&nonce, &aad, &mut f[4].clone()).is_err());
                assert!(cipher.open(&nonce, &f[2], &mut [0u8; 15]).is_err());
            }
            "x25519" => {
                assert_eq!(x25519(&array(&f[0]), &array(&f[1])).unwrap(), f[2][..]);
                assert_eq!(public_key(&array(&f[0])), f[3][..]);
            }
            other => panic!("unknown vector kind {other}"),
        }
    }
    // Guard against a truncated or partly ignored file.
    assert_eq!(counts.len(), 9, "{counts:?}");
    assert!(counts.values().all(|&n| n >= 8), "{counts:?}");
}

#[test]
fn sha256_fips_examples() {
    assert_eq!(
        Sha256::digest(b"abc").as_ref(),
        unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        Sha256::digest(b"").as_ref(),
        unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
}

/// RFC 7748, section 5.2.
#[test]
fn x25519_rfc_7748() {
    let scalar = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let point = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    assert_eq!(
        x25519(&array(&scalar), &array(&point)).unwrap()[..],
        unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")
    );

    // The iterated test: 1 and 1,000 rounds.
    let mut k: [u8; 32] = tachyon_crypto::x25519::BASE_POINT;
    let mut u = k;
    for round in 1..=1000 {
        let next = x25519(&k, &u).unwrap();
        u = k;
        k = next;
        if round == 1 {
            assert_eq!(
                k[..],
                unhex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
            );
        }
    }
    assert_eq!(
        k[..],
        unhex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
    );
}

#[test]
fn x25519_rejects_low_order_points() {
    let secret = [0x42u8; 32];
    assert_eq!(x25519(&secret, &[0u8; 32]), None);
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(x25519(&secret, &one), None);
    // p - 1 and p, which is zero written non-canonically.
    let mut p_minus_1 = [0xffu8; 32];
    p_minus_1[0] = 0xec;
    p_minus_1[31] = 0x7f;
    assert_eq!(x25519(&secret, &p_minus_1), None);
    let mut p = p_minus_1;
    p[0] = 0xed;
    assert_eq!(x25519(&secret, &p), None);
}

/// RFC 8448, section 3: the first derivations of a real handshake.
#[test]
fn tls13_expand_label() {
    let early = hkdf::extract::<Sha256>(&[], &[0u8; 32]);
    assert_eq!(
        early.as_ref(),
        unhex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
    );
    let mut derived = [0u8; 32];
    hkdf::expand_label::<Sha256>(&early, b"derived", &Sha256::digest(b""), &mut derived);
    assert_eq!(
        derived[..],
        unhex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );
}

#[test]
fn constant_time_comparison() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"same", b"same"));
    assert!(!constant_time_eq(b"same", b"sama"));
    assert!(!constant_time_eq(b"same", b"sam"));
}
