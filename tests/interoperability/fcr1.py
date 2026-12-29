#!/usr/bin/env python3
"""Independent FCR1 implementation, for differential testing.

Written from docs/file-format.md. Shares no code with the Rust workspace: all
primitives come from OpenSSL through the `cryptography` package, except
HChaCha20, which OpenSSL does not expose and which is implemented below.

For testing only. It holds whole files in memory and does not wipe secrets.

  fcr1.py vectors <dir>    check the golden vectors in <dir>
  fcr1.py cli <binary>     exchange files and signatures with the fcrypt tool
"""

import hashlib
import hmac
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK = 1024 * 1024
FIXED = struct.Struct(">4sBBBBIII32s19sH")
LABEL = b"ferrocrypt/FCR1/v1/suite-1/"
SIGN_CONTEXT = b"ferrocrypt/ed25519-sha512/v1\0"


def hchacha20(key: bytes, nonce: bytes) -> bytes:
    s = list(struct.unpack("<16I", b"expand 32-byte k" + key + nonce))

    def quarter(a, b, c, d):
        for x, y, z, r in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = (s[x] + s[y]) & 0xFFFFFFFF
            v = s[z] ^ s[x]
            s[z] = ((v << r) | (v >> (32 - r))) & 0xFFFFFFFF

    for _ in range(10):
        for i in range(4):
            quarter(i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return struct.pack("<8I", *s[:4], *s[12:])


def cipher(key: bytes, nonce: bytes):
    return ChaCha20Poly1305(hchacha20(key, nonce[:16])), b"\0" * 4 + nonce[16:]


def schedule(header: bytes, salt: bytes, master: bytes):
    def sub(name):
        return HKDF(hashes.SHA256(), 32, salt, LABEL + name).derive(master)

    mac = hmac.digest(sub(b"header-key"), header, "sha256")
    return sub(b"payload-key"), mac, hashlib.sha256(header + mac).digest()


def master_key(kdf, m, t, p, salt, key, password):
    if kdf == 0:
        return key
    return Argon2id(
        salt=salt, length=32, iterations=t, lanes=p, memory_cost=m
    ).derive(password)


def encrypt(plain, key=None, password=None, metadata=b""):
    kdf, m, t, p = (0, 0, 0, 0) if key else (1, 19 * 1024, 2, 1)
    salt, prefix = os.urandom(32), os.urandom(19)
    header = (
        FIXED.pack(b"FCR1", 1, 1, kdf, 0, m, t, p, salt, prefix, len(metadata))
        + metadata
    )
    master = master_key(kdf, m, t, p, salt, key, password)
    payload_key, mac, aad = schedule(header, salt, master)
    out = [header, mac]
    chunks = [plain[i : i + CHUNK] for i in range(0, len(plain), CHUNK)] or [b""]
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        c, n = cipher(payload_key, prefix + struct.pack(">IB", i, last))
        out.append(c.encrypt(n, chunk, aad))
    return b"".join(out)


def decrypt(data, key=None, password=None):
    magic, ver, suite, kdf, zero, m, t, p, salt, prefix, mlen = FIXED.unpack_from(data)
    assert (magic, ver, suite, zero) == (b"FCR1", 1, 1, 0)
    end = FIXED.size + mlen
    header, tag, body = data[:end], data[end : end + 32], data[end + 32 :]
    master = master_key(kdf, m, t, p, salt, key, password)
    payload_key, mac, aad = schedule(header, salt, master)
    if not hmac.compare_digest(mac, tag):
        raise InvalidTag
    size = CHUNK + 16
    chunks = [body[i : i + size] for i in range(0, len(body), size)]
    out = []
    for i, chunk in enumerate(chunks):
        last = i == len(chunks) - 1
        c, n = cipher(payload_key, prefix + struct.pack(">IB", i, last))
        out.append(c.decrypt(n, chunk, aad))
    return b"".join(out), header[FIXED.size :]


def check_hchacha20():
    # draft-irtf-cfrg-xchacha-03, section 2.2.1
    got = hchacha20(
        bytes(range(32)), bytes.fromhex("000000090000004a0000000031415927")
    )
    assert got.hex() == (
        "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    )


def vectors(directory):
    expected = (b"hello, ferrocrypt", b"golden vector")
    d = Path(directory)
    assert decrypt((d / "fcr1-key.fcr").read_bytes(), key=b"\x42" * 32) == expected
    assert (
        decrypt(
            (d / "fcr1-password.fcr").read_bytes(),
            password=b"correct horse battery staple",
        )
        == expected
    )
    print("golden vectors: ok")


def cli(binary):
    binary = str(Path(binary).resolve())
    password = "pässword"

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)

        def fc(*args, stdin=b""):
            subprocess.run([binary, *map(str, args)], input=stdin, check=True, cwd=d)

        def value(name):
            return bytes.fromhex((d / name).read_text().strip().split(":")[1])

        fc("keygen", "symmetric", "--out", "k")
        key = value("k")
        pw = (password + "\n").encode()
        for size in (0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 12345):
            plain = os.urandom(size)
            (d / "p").write_bytes(plain)
            fc("encrypt", "p", "--out", "c", "--key-file", "k", "--metadata", "m", "--force")
            assert decrypt((d / "c").read_bytes(), key=key) == (plain, b"m")
            (d / "c").write_bytes(encrypt(plain, key=key))
            fc("decrypt", "c", "--out", "o", "--key-file", "k", "--force")
            assert (d / "o").read_bytes() == plain
        print("key-file exchange, both directions: ok")

        fc("encrypt", "p", "--out", "c", "--password-stdin", "--kdf", "low", "--force", stdin=pw)
        assert decrypt((d / "c").read_bytes(), password=password.encode())[0] == plain
        (d / "c").write_bytes(encrypt(plain, password=password.encode()))
        fc("decrypt", "c", "--out", "o", "--password-stdin", "--force", stdin=pw)
        assert (d / "o").read_bytes() == plain
        print("password exchange, both directions: ok")

        fc("keygen", "ed25519", "--private", "sk", "--public", "pk")
        fc("sign", "p", "--key-file", "sk", "--out", "sig")
        message = SIGN_CONTEXT + hashlib.sha512(plain).digest()
        Ed25519PublicKey.from_public_bytes(value("pk")).verify(value("sig"), message)
        sig = Ed25519PrivateKey.from_private_bytes(value("sk")).sign(message)
        (d / "sig").write_text(f"ferrocrypt-ed25519-signature-v1:{sig.hex()}\n")
        fc("verify", "p", "--signature", "sig", "--public-key", "pk")
        print("signature exchange, both directions: ok")


if __name__ == "__main__":
    commands = {"vectors": vectors, "cli": cli}
    if len(sys.argv) != 3 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    check_hchacha20()
    commands[sys.argv[1]](sys.argv[2])
