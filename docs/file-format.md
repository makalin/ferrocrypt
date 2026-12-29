# FCR1 file format

Version 1, suite 1. This document is normative: `tests/interoperability/fcr1.py`
is a second implementation written against it. **The format has not been
independently reviewed.**

All integers are unsigned and big-endian. `||` is concatenation.

## Layout

```text
file   = header || header_mac || chunk[0] || ... || chunk[n-1]      n >= 1
```

### Header

| Offset | Size | Field | Suite 1 value |
|---:|---:|---|---|
| 0 | 4 | magic | ASCII `FCR1` |
| 4 | 1 | version | `1` |
| 5 | 1 | suite | `1` |
| 6 | 1 | kdf | `0` = key file, `1` = Argon2id |
| 7 | 1 | reserved | `0` |
| 8 | 4 | Argon2 memory, KiB | `0` if kdf = 0 |
| 12 | 4 | Argon2 iterations | `0` if kdf = 0 |
| 16 | 4 | Argon2 lanes | `0` if kdf = 0 |
| 20 | 32 | salt | random per file |
| 52 | 19 | nonce prefix | random per file |
| 71 | 2 | metadata length *L* | 0 to 4096 |
| 73 | *L* | metadata | opaque; **not encrypted** |

The 32-byte `header_mac` follows at offset 73 + *L*.

A reader must reject any other version, suite or kdf, a non-zero reserved byte,
non-zero Argon2 fields when kdf = 0, *L* > 4096, and Argon2 parameters outside
these bounds, before allocating memory for them:

| Parameter | Min | Max |
|---|---:|---:|
| memory (KiB) | 19456 (19 MiB) | 1048576 (1 GiB) |
| iterations | 2 | 16 |
| lanes | 1 | 16 |
| memory × iterations (KiB) | – | 4194304 (4 GiB) |

There is no algorithm negotiation: the suite number fixes every algorithm and
length below. A change to any of them requires a new suite or version number.

## Key schedule

```text
master      = the 32-byte key                                             kdf = 0
            | Argon2id(v=0x13, password, salt, memory, iterations, lanes, 32)   kdf = 1

header_key  = HKDF-SHA256(ikm=master, salt=salt, info="ferrocrypt/FCR1/v1/suite-1/header-key",  32)
payload_key = HKDF-SHA256(ikm=master, salt=salt, info="ferrocrypt/FCR1/v1/suite-1/payload-key", 32)

header_mac  = HMAC-SHA256(header_key, header)
aad         = SHA-256(header || header_mac)
```

Passwords are used as raw bytes, without Unicode normalisation; `fcrypt` passes
UTF-8. Argon2's secret and associated-data inputs are empty. HKDF is
extract-then-expand (RFC 5869), and `info` has no terminator.

A reader must verify `header_mac` in constant time before processing chunks.

## Chunks

Plaintext is split into chunks of exactly 1048576 bytes (1 MiB), except the
last, which holds the remainder. An empty file has one empty chunk. Otherwise
the last chunk is never empty: a file of exactly 1 MiB has one full chunk.

Each chunk is sealed with XChaCha20-Poly1305 as STREAM (Hoang, Reyhanitabar,
Rogaway, Vizár, 2015) with the BE32 layout of the RustCrypto `aead-stream`
crate:

```text
nonce[i] = nonce_prefix (19) || u32(i) || last (1)       last = 1 for the final chunk, else 0
chunk[i] = XChaCha20-Poly1305(payload_key, nonce[i], aad, plaintext[i])
```

The 16-byte tag follows the ciphertext. Chunk lengths are not stored. A reader
consumes 1048592 bytes at a time; the chunk that ends at end-of-file is final.

A file holds at most 2^32 chunks (4 PiB). A reader must reject an empty final
chunk with *i* > 0, and must not present any plaintext as valid until the final
chunk has authenticated.

## Properties

| Attack | Detected because |
|---|---|
| Header or metadata changed | `header_mac`, and `aad` in every chunk |
| Chunks reordered, duplicated or dropped | index is in the nonce |
| Truncated at a chunk boundary | the new last chunk was sealed with `last = 0` |
| Data appended | the old final chunk was sealed with `last = 1` |
| Chunks from another file | salt gives each file its own payload key |
| File crafted to open under several passwords | `header_mac` commits to the master key |

## Test vectors

`tests/vectors/`: plaintext `hello, ferrocrypt`, metadata `golden vector`, salt
`00 01 … 1f`, nonce prefix `40 41 … 52`.

- `fcr1-key.fcr`: key is 32 bytes of `42`.
- `fcr1-password.fcr`: password `correct horse battery staple`, 19 MiB, 2 iterations, 1 lane.
