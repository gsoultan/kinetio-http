"""Regenerate tests/vectors.txt from independent implementations: Python's
hashlib and hmac, and OpenSSL through the `cryptography` package.

    python3 tests/generate_vectors.py > tests/vectors.txt

The output is deterministic. Each line is a kind followed by hex fields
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
