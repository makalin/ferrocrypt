<p align="center"><img src="logo.png" alt="FerroCrypt" width="420"></p>

# FerroCrypt

**Modern cryptography. Rust safety. Minimal surface.**

> **Status: v0.1, working but not independently audited.** The library, the `fcrypt`
> command-line tool and the FCR1 file format are implemented and tested. Until
> someone qualified has reviewed them, do not make FerroCrypt the only
> protection for data that matters.

FerroCrypt is a cross-platform cryptography toolkit built in Rust. It aims to make the *safe path the easy path* through a small typed library, a practical CLI, and a [documented encrypted-file format](docs/file-format.md).

Instead of implementing cryptographic mathematics from scratch, FerroCrypt uses established upstream implementations and concentrates on secure composition, sensible defaults, misuse resistance, and testability.

**Targets:** Windows (x64), macOS (Apple Silicon and Intel), Linux (x64/ARM64).  
**Interfaces:** Rust API and CLI; optional C ABI later.  
**License:** Apache-2.0.

## Quick start

Requires Rust 1.88 or newer.

```bash
git clone https://github.com/makalin/ferrocrypt.git
cd ferrocrypt
cargo build --release --locked      # target/release/fcrypt (fcrypt.exe on Windows)
cargo test --workspace --locked
```

To put `fcrypt` on your `PATH`: `cargo install --locked --path crates/ferrocrypt-cli`.

## Why build this?

[theminDstone/minDcrypt](https://github.com/themindstone/minDcrypt) (repository owner: `themindstone`) is a readable, dependency-free, portable C99 cryptographic library. It implements hashes, symmetric and asymmetric encryption, signing, and key derivation. Its documentation explicitly states that it has not been independently audited; its security notes also record serious bugs in v0.2.0, subsequently fixed.

FerroCrypt is **not** a claim that Rust alone makes cryptography secure, or that a custom Rust wrapper is automatically safer than minDcrypt. The design changes the problem: reuse reviewed primitives, expose fewer hazardous operations, and make failure conditions and the threat model explicit.

| Concern | minDcrypt | FerroCrypt |
|---|---|---|
| Implementation | Portable C99, cryptographic algorithms implemented from scratch | Rust orchestration with mature third-party primitives |
| Scope | Broad standards-level operations | Smaller task-oriented safe API, expandable by modules |
| File encryption | Must be assembled by caller | Authenticated chunked file format and CLI |
| Password-based encryption | scrypt/PBKDF2 available | Argon2id by default; bounded resource limits |
| Nonce handling | High-level `cl_seal` generates nonce; low-level modes available | High-level API exclusively generates and packages nonces |
| Authentication | Supports AEAD and unauthenticated modes | Authenticated encryption only in default facade |
| Memory | Manual wiping | Strong types, zeroizing secret buffers; limitations documented |
| PQ algorithms | Not included | Optional post-quantum feature in future |
| Assurance | Test vectors, sanitizers, timing measurements; no independent audit | Test vectors, property tests, fuzz targets, a second implementation of the format; no independent audit |

## Design principles

1. **Encrypt-and-authenticate by default.** No AES-ECB, CBC, CTR, or raw ChaCha20 in the safe facade.
2. **No caller-managed nonces in the main API.** Each encryption uses a fresh nonce from the operating system CSPRNG. There is no advanced nonce interface.
3. **Domain-separated keys.** A key for file encryption cannot be silently reused as a signing or key-agreement key.
4. **Secrets are not strings.** Secret types avoid `Debug`, accidental clones, logging, and serialization. Memory is zeroized where achievable.
5. **Authenticated metadata.** Version, algorithm ID, chunk index, final-chunk flag, and file header context are authenticated.
6. **Version everything.** Format and algorithm versions are explicit; no silent compatibility guesses or downgrade fallback.
7. **Fail closed.** Invalid ciphertext, malformed header, wrong password, truncated file, and unknown algorithms return errors, never partial plaintext outputs.
8. **Portable by design.** `std` on desktop in v1, minimal build scripts, no required OpenSSL or proprietary runtime.
9. **Cryptographic agility without unsafe negotiation.** New algorithms get new suite IDs; existing ciphertext remains decryptable through explicit versioned handlers.
10. **Prove what can be measured.** Avoid claiming constant-time or FIPS compliance without algorithm-specific evidence and validation.

## Scope

### v0.1: core crate and CLI

Everything in the *Included* column is implemented. X25519 key agreement is library-only.

| Category | Included | Optional / later |
|---|---|---|
| Authenticated encryption | XChaCha20-Poly1305 | AES-256-GCM-SIV; AES-256-GCM where interoperability requires it |
| Hashing | BLAKE3, SHA-256 | SHA-512 / SHA-3 |
| Password-based key derivation | Argon2id | scrypt compatibility |
| Key derivation | HKDF-SHA256 | — |
| Signing | Ed25519 | P-256 ECDSA for interoperability |
| Key agreement | X25519 + HKDF | Hybrid KEM extension |
| Streaming file encryption | Authenticated fixed-size chunks | Async I/O |
| CLI | `encrypt`, `decrypt`, `hash`, `keygen`, `sign`, `verify`, `inspect` | `recipient`, `rekey` |
| Secret storage | User-supplied keys, explicit key files with restrictive permissions | OS keychain / TPM integration |

**Important:** X25519 establishes a shared secret, not identity. An authenticated recipient-key workflow must pin or verify recipient identities and bind protocol context into the KDF. Do not treat bare X25519 as authenticated messaging.

### Deliberately excluded from the default API

- Homegrown cryptographic primitives, unauthenticated encryption, deterministic encryption by default.
- Legacy hashes for new security decisions (MD5/SHA-1) and weak ciphers (DES/RC4).
- Parsing arbitrary PEM/DER/X.509 material before a clear interoperability use case exists.
- Custom TLS, custom networking handshakes, or homegrown password managers.
- Silent auto-detection of legacy encrypted formats.

## Project layout

```text
ferrocrypt/
├── crates/
│   ├── ferrocrypt-core/       # typed primitives: sealed boxes, keys, KDFs, hashes, signatures
│   ├── ferrocrypt-file/       # FCR1 format, bounded streaming, atomic output, key files
│   └── ferrocrypt-cli/        # the `fcrypt` executable
├── docs/                      # format specification, threat model, design, benchmarks
├── tests/
│   ├── vectors/               # golden FCR1 files
│   └── interoperability/      # independent Python implementation of FCR1
├── fuzz/                      # cargo-fuzz targets (separate workspace)
├── deny.toml                  # dependency, advisory and license policy
└── .github/workflows/         # CI, dependency audit, release drafts
```

## Command line

```bash
# Encrypt with a password, entered at a prompt
fcrypt encrypt report.pdf --out report.pdf.fcr

# Decrypt. The output only appears once the whole file has been authenticated.
fcrypt decrypt report.pdf.fcr --out report.pdf

# Encrypt with a random key instead. The key file is readable only by you.
fcrypt keygen symmetric --out archive.key
fcrypt encrypt photos.tar --key-file archive.key --out photos.tar.fcr

# Hash files
fcrypt hash sha256 firmware.bin
fcrypt hash blake3 firmware.bin

# Sign and verify
fcrypt keygen ed25519 --private signing.key --public signing.pub
fcrypt sign release.tar --key-file signing.key --out release.tar.sig
fcrypt verify release.tar --signature release.tar.sig --public-key signing.pub

# Show the visible, unverified header of an encrypted file
fcrypt inspect report.pdf.fcr
```

- **Losing the password or key means losing the data.** There is no recovery.
- Secrets are never accepted as arguments. For scripts, `--password-stdin` reads the first line of standard input.
- `--kdf low|standard|strong` sets the cost of guessing a password: 64 MiB × 2, 256 MiB × 3 (default) or 1 GiB × 4. Decryption needs the same memory.
- `--metadata TEXT` stores a label that is tamper-evident but **not encrypted**.
- Existing files are only replaced with `--force`, and only after the operation has succeeded.
- The key file in use is never replaced, even with `--force`.
- Exit status: 0 success, 1 failure (including a bad signature), 2 incorrect usage.

## Rust API

```rust
use ferrocrypt_core::{SealedBox, SecretKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = SecretKey::generate()?;
    let message = b"hello, ferrocrypt";
    let aad = b"document:v1";

    // Internally generates a unique random nonce and includes it in the envelope.
    let sealed = SealedBox::seal(&key, message, aad)?;
    let opened = SealedBox::open(&key, &sealed, aad)?;

    assert_eq!(opened.as_slice(), message);
    Ok(())
}
```

For files, use `ferrocrypt_file::{encrypt_file, decrypt_file}`. The crates are not on crates.io; depend on them by git or path. Run `cargo doc --open` for the full API.

Secret types are neither `Copy`, `Clone` nor `Debug`, and are zeroized on drop. Zeroization does **not** guarantee that copies in registers, swap, core dumps, or compiler-created temporaries disappear.

## File format: FCR1

[docs/file-format.md](docs/file-format.md) specifies FCR1 byte for byte. It is **not an audited standard**.

```text
+--------------------------------------------+
| "FCR1", version, suite, KDF and its costs  |
| random salt, random nonce prefix           |
| visible metadata (optional)                |
| header MAC                                 |
+--------------------------------------------+
| chunk 0: 1 MiB encrypted + tag             |
| ...                                        |
| final chunk: up to 1 MiB encrypted + tag   |
+--------------------------------------------+
```

- The suite number fixes every algorithm and length. Nothing is negotiated.
- Chunks use XChaCha20-Poly1305 in the STREAM construction from RustCrypto's `aead-stream`, which binds the chunk index and a final-chunk flag into the nonce. A hash of the whole header is authenticated with every chunk.
- Reordering, insertion, omission, truncation and extension are detected.
- Each file has its own keys, derived with HKDF-SHA256 from a random salt and labelled by purpose.
- Argon2id costs read from a file are checked against fixed limits before any memory is allocated.
- Memory use is constant regardless of file size.
- File length, name, timestamps and metadata remain visible. There is no padding.

## Security model

Summary; see [docs/threat-model.md](docs/threat-model.md) and [docs/security-design.md](docs/security-design.md).

### Intended protections

- File contents remain confidential against a party possessing only encrypted files and their visible metadata, assuming strong keys/passwords and secure endpoints.
- Modifications, wrong keys, corrupt chunks, stream truncation, and reordered chunks are rejected.
- Key derivation resists offline guessing **only to the extent** that the password is strong and Argon2id cost is properly calibrated.
- The high-level API reduces nonce reuse and accidental unauthenticated encryption.

### Out of scope

- Compromised host, keyloggers, malware, hostile OS, malicious boot firmware, or memory forensics on a running endpoint.
- Shoulder surfing, stolen key files, weak passwords, and users voluntarily disclosing secrets.
- Rollback/replay of an *entire valid encrypted file* without external version tracking.
- Secure deletion of plaintext from SSDs and backups.
- Hiding file size, timing, access patterns, or file presence.
- Side-channel immunity or FIPS 140-3 certification.

No cryptographic software should be considered production-safe solely because it uses Rust or well-known algorithm names. Its **composition, serialization, key lifecycle, error behavior, and build supply chain** still require validation.

## Dependencies

| Function | Crate |
|---|---|
| XChaCha20-Poly1305, STREAM | [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305), [`aead-stream`](https://crates.io/crates/aead-stream) |
| Password KDF | [`argon2`](https://crates.io/crates/argon2) |
| HKDF, HMAC | [`hkdf`](https://crates.io/crates/hkdf), [`hmac`](https://crates.io/crates/hmac) |
| Hashing | [`blake3`](https://crates.io/crates/blake3), [`sha2`](https://crates.io/crates/sha2) |
| Ed25519, X25519 | [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek), [`x25519-dalek`](https://crates.io/crates/x25519-dalek) |
| Randomness | [`getrandom`](https://crates.io/crates/getrandom) |
| Secret cleanup, constant-time operations | [`zeroize`](https://crates.io/crates/zeroize), [`subtle`](https://crates.io/crates/subtle), [`base16ct`](https://crates.io/crates/base16ct) |
| CLI | [`clap`](https://crates.io/crates/clap), [`rpassword`](https://crates.io/crates/rpassword) |

`Cargo.lock` is committed. CI checks advisories, licenses and sources with `cargo-deny`. FerroCrypt makes no claim of `no_std`, FIPS, secure-enclave or post-quantum support.

## Testing

```bash
cargo test --workspace --locked            # unit, property, tampering and CLI tests
cargo clippy --workspace --all-targets -- -D warnings
cargo bench -p ferrocrypt-file             # results: docs/benchmarks.md
cargo +nightly fuzz run fcr1_decrypt       # also fcr1_tamper, sealed_box, key_files
```

The tests cover published RFC, FIPS and IETF draft vectors, golden files, every single-bit change and every truncation of small files, chunk reordering and splicing, hostile headers, and cleanup after failure. An [independent implementation](docs/interoperability.md) exchanges files and signatures with `fcrypt` in both directions.

Not done yet: long fuzzing campaigns, Miri and sanitizer runs, timing analysis, and an external review.

## Roadmap

| Phase | Deliverable | Status |
|---|---|---|
| 0–3 | Specification, core, files, CLI | Implemented in v0.1 |
| 4 — Hardening | Fuzz campaigns, fault injection, reproducible releases | CI, fuzz targets and release workflow in place; campaigns to do |
| 5 — Stable | Independent security audit and remediation | Not started |
| Future | Recipients, rekeying, OS keychain, C ABI, optional hybrid PQ key establishment | Each needs its own security review |

Details and priorities are in [TODO.md](TODO.md).

## Contributions

Prefer small changes with clear test cases. For cryptographic changes, open a design discussion and link to the relevant standard or analysis before sending code. Do not accept new algorithms merely to increase the feature count.

## Security reporting

Do not post suspected vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## Inspiration and attribution

Inspired by [themindstone/minDcrypt](https://github.com/themindstone/minDcrypt) and the broader RustCrypto ecosystem. FerroCrypt is an independent implementation and is not affiliated with those projects.

## License

Apache-2.0
