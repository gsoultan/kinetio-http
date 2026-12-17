"""Regenerate tests/vectors.txt: QUIC packets protected by a reference
written here on top of OpenSSL (through the `cryptography` package).

    python3 tests/generate_vectors.py > tests/vectors.txt

The keys are QUIC version 1 Initial keys, derived from a connection ID.

Each line: whose packets the keys protect, the connection ID the keys are
derived from, largest packet number received before
this one ("-" for none), packet number, packet number length, header up to
the packet number, plaintext payload, and the protected packet."""

import hashlib
import hmac
import random

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

rng = random.Random(0x9000)


def rand(n):
    return bytes(rng.getrandbits(8) for _ in range(n))


def label(secret, name, n):
    full = b"tls13 " + name
    info = n.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), n, info).derive(secret)


SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def initial_secret(connection_id, side):
    initial = hmac.new(SALT, connection_id, hashlib.sha256).digest()
    return label(initial, b"client in" if side == "client" else b"server in", 32)


def varint(value, size=None):
    size = size or (1 if value < 64 else 2 if value < 16384 else 4 if value < 2**30 else 8)
    return (value | ({1: 0, 2: 1, 4: 2, 8: 3}[size] << (8 * size - 2))).to_bytes(size, "big")


def protect(suite, secret, header, pn, pn_len, payload, long_header):
    if suite == "aes":
        key, hp = label(secret, b"quic key", 16), label(secret, b"quic hp", 16)
        aead = AESGCM(key)
    else:
        key, hp = label(secret, b"quic key", 32), label(secret, b"quic hp", 32)
        aead = ChaCha20Poly1305(key)
    iv = label(secret, b"quic iv", 12)
    nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
    header = bytes([header[0] | (pn_len - 1)]) + header[1:]
    truncated = (pn & (256**pn_len - 1)).to_bytes(pn_len, "big")
    sealed = aead.encrypt(nonce, payload, header + truncated)
    sample = (truncated + sealed)[4:20]
    if suite == "aes":
        encryptor = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = encryptor.update(sample)
    else:
        encryptor = Cipher(algorithms.ChaCha20(hp, sample), mode=None).encryptor()
        mask = encryptor.update(bytes(5))
    first = header[0] ^ (mask[0] & (0x0F if long_header else 0x1F))
    masked_pn = bytes(a ^ b for a, b in zip(truncated, mask[1:]))
    return bytes([first]) + header[1:] + masked_pn + sealed


def emit(*fields):
    print(*[f if isinstance(f, str) else (f.hex() or "-") for f in fields])


for case in range(240):
    side = "client" if case % 2 else "server"
    key_id = rand(rng.choice([8, 12, 20]))
    secret = initial_secret(key_id, side)
    pn_len = rng.choice([1, 2, 3, 4]) if case % 3 else 4
    largest = rng.choice([None, 0, 5, 200, 70000, 2**32 + 9, 2**40])
    # A packet number the receiver can recover: within reach of `largest`.
    base = 0 if largest is None else largest + 1
    reach = 256**pn_len // 2
    pn = max(0, base + rng.randrange(-(reach - 1), reach - 1)) if largest is not None \
        else rng.randrange(0, reach)
    payload = rand(rng.choice([4, 5, 20, 100, 1200]))
    dcid, scid = rand(rng.choice([0, 8, 20])), rand(rng.choice([0, 8, 20]))
    shape = case % 4
    if shape == 0:  # Short header.
        header = bytes([0x40 | (rng.getrandbits(1) << 2)]) + dcid
        long_header = False
    else:
        kind = 0 if shape == 1 else 2
        header = bytes([0xC0 | (kind << 4)]) + (1).to_bytes(4, "big")
        header += bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
        if kind == 0:
            token = rand(rng.choice([0, 0, 16]))
            header += varint(len(token)) + token
        # The canonical cases use a two-byte length, as tachyon writes.
        size = 2 if pn_len == 4 else rng.choice([None, 2, 4])
        header += varint(pn_len + len(payload) + 16, size)
        long_header = True
    packet = protect("aes", secret, header, pn, pn_len, payload, long_header)
    emit(side, key_id, "-" if largest is None else str(largest), str(pn), str(pn_len),
         bytes([header[0] | (pn_len - 1)]) + header[1:], payload, packet, dcid, scid)
