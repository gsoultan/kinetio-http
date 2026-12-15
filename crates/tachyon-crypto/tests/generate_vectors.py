"""Regenerate tests/vectors.txt from independent implementations: Python's
hashlib and hmac, and OpenSSL through the `cryptography` package.

    python3 tests/generate_vectors.py > tests/vectors.txt

Everything but the OpenSSL-made ECDSA signatures (the last field of the
"ecdsa" lines) is deterministic. Each line is a kind followed by hex fields
("-" for an empty field)."""

import hashlib
import hmac
import random

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives import serialization

rng = random.Random(0x7AC4)


def rand(n):
    return bytes(rng.getrandbits(8) for _ in range(n))


def emit(kind, *fields):
    print(kind, *[f.hex() or "-" for f in fields])


LENGTHS = list(range(0, 300)) + [511, 512, 513, 1000, 4096, 10007]

for n in LENGTHS:
    data = rand(n)
    emit("sha256", data, hashlib.sha256(data).digest())
    emit("sha384", data, hashlib.sha384(data).digest())
    emit("sha512", data, hashlib.sha512(data).digest())

for n in [0, 1, 20, 31, 32, 33, 64, 65, 127, 128, 129, 200]:
    for m in [0, 1, 50, 200]:
        key, data = rand(n), rand(m)
        emit("hmac256", key, data, hmac.new(key, data, "sha256").digest())
        emit("hmac384", key, data, hmac.new(key, data, "sha384").digest())

for alg, name in [(hashes.SHA256(), "hkdf256"), (hashes.SHA384(), "hkdf384")]:
    for out_len in [1, 12, 16, 32, 48, 49, 100, 255]:
        salt, ikm, info = rand(rng.randrange(0, 80)), rand(rng.randrange(1, 80)), rand(rng.randrange(0, 80))
        okm = HKDF(alg, out_len, salt or None, info).derive(ikm)
        emit(name, salt, ikm, info, okm)

for n in list(range(0, 140)) + [255, 256, 257, 1000, 16384]:
    key, nonce, aad, msg = rand(32), rand(12), rand(rng.randrange(0, 40)), rand(n)
    emit("chacha20poly1305", key, nonce, aad, msg, ChaCha20Poly1305(key).encrypt(nonce, msg, aad))

raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
for _ in range(200):
    secret, peer_secret = rand(32), rand(32)
    private = X25519PrivateKey.from_private_bytes(secret)
    peer = X25519PrivateKey.from_private_bytes(peer_secret).public_key()
    emit("x25519", secret, peer.public_bytes(*raw), private.exchange(peer), private.public_key().public_bytes(*raw))

# ECDSA over P-256. The expected signatures come from a reference written
# here with Python integers and affine formulas (RFC 6979 nonces), which
# shares nothing with the Rust code; OpenSSL then confirms each one, and
# also contributes signatures of its own for the verifier.
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def point_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def point_mul(k, point):
    out = None
    while k:
        if k & 1:
            out = point_add(out, point)
        point = point_add(point, point)
        k >>= 1
    return out


def rfc6979_sign(d, message):
    h1 = hashlib.sha256(message).digest()
    z = int.from_bytes(h1, "big")
    x, h = d.to_bytes(32, "big"), (z % N).to_bytes(32, "big")
    v, k = b"\x01" * 32, b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h, "sha256").digest()
    v = hmac.new(k, v, "sha256").digest()
    k = hmac.new(k, v + b"\x01" + x + h, "sha256").digest()
    v = hmac.new(k, v, "sha256").digest()
    while True:
        v = hmac.new(k, v, "sha256").digest()
        nonce = int.from_bytes(v, "big")
        if 1 <= nonce < N:
            r = point_mul(nonce, G)[0] % N
            s = pow(nonce, -1, N) * (z + r * d) % N
            if r and s:
                return r, s
        k = hmac.new(k, v + b"\x00", "sha256").digest()
        v = hmac.new(k, v, "sha256").digest()


for i in range(60):
    d = rng.randrange(1, N) if i > 3 else [1, 2, N - 1, N - 2][i]
    message = rand(rng.randrange(0, 100))
    r, s = rfc6979_sign(d, message)
    private = ec.derive_private_key(d, ec.SECP256R1())
    public = private.public_key()
    public.verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
    numbers = public.public_numbers()
    sec1 = b"\x04" + numbers.x.to_bytes(32, "big") + numbers.y.to_bytes(32, "big")
    openssl_r, openssl_s = decode_dss_signature(private.sign(message, ec.ECDSA(hashes.SHA256())))
    emit("ecdsa", d.to_bytes(32, "big"), sec1, message,
         r.to_bytes(32, "big") + s.to_bytes(32, "big"), encode_dss_signature(r, s),
         openssl_r.to_bytes(32, "big") + openssl_s.to_bytes(32, "big"))

# AES-128: single blocks, then GCM.
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

for _ in range(100):
    key, block = rand(16), rand(16)
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    emit("aes128", key, block, encryptor.update(block) + encryptor.finalize())

for n in list(range(0, 70)) + [255, 256, 257, 1200, 1500]:
    key, nonce, aad, msg = rand(16), rand(12), rand(rng.randrange(0, 40)), rand(n)
    emit("aes128gcm", key, nonce, aad, msg, AESGCM(key).encrypt(nonce, msg, aad))
