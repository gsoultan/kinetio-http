//! Every primitive against vectors produced by other implementations
//! (see `generate_vectors.py`), plus vectors from the RFCs.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tachyon_crypto::aead::ChaCha20Poly1305;
use tachyon_crypto::aes::{Aes128, Aes128Gcm};
use tachyon_crypto::hash::{Hash, Sha256, Sha384, Sha512};
use tachyon_crypto::hmac::Hmac;
use tachyon_crypto::p256::{Signature, SigningKey, VerifyingKey};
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
            "ecdsa" => {
                let key = SigningKey::from_bytes(&array(&f[0])).unwrap();
                let public = key.verifying_key();
                assert_eq!(public.to_sec1()[..], f[1][..]);
                assert_eq!(VerifyingKey::from_sec1(&f[1]), Some(public));

                // Deterministic nonces make the signature reproducible.
                let signature = key.sign(&f[2]);
                assert_eq!([signature.r, signature.s].concat(), f[3]);
                let mut der = Vec::new();
                signature.write_der(&mut der);
                assert_eq!(der, f[4]);
                assert_eq!(Signature::from_der(&der), Some(signature));
                assert!(public.verify(&f[2], &signature));

                // A signature OpenSSL made with its own random nonce.
                let theirs = Signature {
                    r: array(&f[5][..32]),
                    s: array(&f[5][32..]),
                };
                assert!(public.verify(&f[2], &theirs));

                // Anything else must fail.
                let mut message = f[2].clone();
                message.push(1);
                assert!(!public.verify(&message, &theirs));
                let mut wrong = theirs;
                wrong.s[31] ^= 1;
                assert!(!public.verify(&f[2], &wrong));
                let mut wrong = theirs;
                wrong.r[0] ^= 0x40;
                assert!(!public.verify(&f[2], &wrong));
                let other = SigningKey::from_bytes(&[7; 32]).unwrap().verifying_key();
                assert!(!other.verify(&f[2], &theirs));
            }
            "aes128" => {
                let cipher = Aes128::new(&array(&f[0]));
                assert_eq!(cipher.encrypt_block(&array(&f[1])), f[2][..]);
            }
            "aes128gcm" => {
                let cipher = Aes128Gcm::new(&array(&f[0]));
                let nonce = array(&f[1]);
                let mut buf = b"prefix".to_vec();
                buf.extend_from_slice(&f[3]);
                cipher.seal(&nonce, &f[2], &mut buf, 6);
                assert_eq!(&buf[6..], f[4]);

                let mut sealed = f[4].clone();
                assert_eq!(cipher.open(&nonce, &f[2], &mut sealed).unwrap(), f[3]);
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
            other => panic!("unknown vector kind {other}"),
        }
    }
    // Guard against a truncated or partly ignored file.
    assert_eq!(counts.len(), 12, "{counts:?}");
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

/// RFC 6979, appendix A.2.5: P-256 with SHA-256, message "sample".
#[test]
fn ecdsa_rfc_6979() {
    let key = unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let signature = SigningKey::from_bytes(&array(&key))
        .unwrap()
        .sign(b"sample");
    assert_eq!(
        signature.r[..],
        unhex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    );
    assert_eq!(
        signature.s[..],
        unhex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    );
}

#[test]
fn ecdsa_rejects_bad_keys_and_signatures() {
    let n = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    assert!(SigningKey::from_bytes(&[0; 32]).is_none());
    assert!(SigningKey::from_bytes(&array(&n)).is_none());
    assert!(SigningKey::from_bytes(&[0xff; 32]).is_none());

    let key = SigningKey::from_bytes(&[9; 32]).unwrap().verifying_key();
    let sec1 = key.to_sec1();
    // Off the curve, compressed, wrong length, coordinate out of range.
    let mut off = sec1;
    off[64] ^= 1;
    assert!(VerifyingKey::from_sec1(&off).is_none());
    assert!(VerifyingKey::from_sec1(&sec1[..33]).is_none());
    assert!(VerifyingKey::from_sec1(&sec1[..64]).is_none());
    let mut big = sec1;
    big[1..33].fill(0xff);
    assert!(VerifyingKey::from_sec1(&big).is_none());

    // r or s of zero, or not below the order.
    let good = SigningKey::from_bytes(&[9; 32]).unwrap().sign(b"m");
    for (r, s) in [
        ([0; 32], good.s),
        (good.r, [0; 32]),
        (array(&n), good.s),
        (good.r, array(&n)),
    ] {
        assert!(!key.verify(b"m", &Signature { r, s }));
    }

    // DER that is not exactly a signature.
    let mut der = Vec::new();
    good.write_der(&mut der);
    assert!(Signature::from_der(&der[..der.len() - 1]).is_none());
    let mut trailing = der.clone();
    trailing.push(0);
    assert!(Signature::from_der(&trailing).is_none());
    assert!(Signature::from_der(&[0x30, 0]).is_none());
}

#[test]
fn loads_private_keys() {
    use tachyon_crypto::p256::KeyError;
    let public = unhex(include_str!("fixtures/public.hex").trim());
    for pem in [
        include_str!("fixtures/pkcs8.pem"),
        include_str!("fixtures/sec1.pem"),
    ] {
        let key = SigningKey::from_pem(pem).unwrap();
        assert_eq!(key.verifying_key().to_sec1()[..], public[..]);
    }
    assert_eq!(
        SigningKey::from_pem(include_str!("fixtures/rsa.pem")).err(),
        Some(KeyError::Unsupported)
    );
    assert_eq!(
        SigningKey::from_pem(include_str!("fixtures/p384.pem")).err(),
        Some(KeyError::Unsupported)
    );
    assert_eq!(
        SigningKey::from_pem(include_str!("fixtures/cert.pem")).err(),
        Some(KeyError::NoKey)
    );
    assert_eq!(SigningKey::from_pem("").err(), Some(KeyError::NoKey));

    // Truncations of a good key never panic and never load.
    let der = tachyon_crypto::pem::parse(include_str!("fixtures/pkcs8.pem")).unwrap()[0]
        .data
        .clone();
    for cut in 0..der.len() {
        assert!(SigningKey::from_pkcs8_der(&der[..cut]).is_err());
    }
}

/// FIPS 197, appendix C.1.
#[test]
fn aes128_fips_197() {
    let key = unhex("000102030405060708090a0b0c0d0e0f");
    let block = unhex("00112233445566778899aabbccddeeff");
    assert_eq!(
        Aes128::new(&array(&key)).encrypt_block(&array(&block))[..],
        unhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    );
}
