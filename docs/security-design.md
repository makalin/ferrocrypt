# Security design

Why things are the way they are. The format itself is in
[file-format.md](file-format.md).

**No primitives of our own.** Ciphers, hashes, KDFs and curves come from
RustCrypto, dalek and BLAKE3. FerroCrypt only composes them.

**Nonces are not in the API.** Neither `SealedBox` nor the file API accepts one.
24-byte XChaCha20 nonces are long enough to pick at random. Files additionally
derive a fresh key from a random 256-bit salt.

**Header MAC as well as chunk tags.** Poly1305 AEADs are not key-committing: a
ciphertext can be built to open under several keys, which enables
partitioning-oracle attacks on passwords. HMAC-SHA256 under an HKDF-derived key
commits to the master key. It also reports a wrong password before touching the
data. `SealedBox` has no such commitment, and says so.

**Wrong password and modified header are one error.** They cannot be told apart
cryptographically, and pretending otherwise would mislead.

**Argon2id with one lane.** The implementation computes lanes sequentially, so
more lanes would add nothing for the defender while helping an attacker with
parallel hardware. The presets follow libsodium's interactive, moderate and
sensitive memory and iteration costs.

**Limits apply on both sides.** The same `Argon2Params::new` validates settings
for writing and headers being read. The floor keeps weak files from being
created; the ceiling keeps a hostile header from demanding 4 TiB.

**Signatures cover a hash, with a context.** Ed25519 signs
`"ferrocrypt/ed25519-sha512/v1\0" || SHA-512(file)`. This allows streaming of
large files while remaining plain Ed25519, so any library can check it.
The prefix keeps signatures from being valid in other protocols. Verification
is strict: low-order keys and malleable signatures are rejected.

**X25519 is library-only.** `AgreementSecretKey::agree` binds both public keys,
the roles and a context into the result, but cannot authenticate the peer. A
CLI recipient mode would need an answer to key verification first.

**Labelled key files.** `ferrocrypt-<type>-v1:<hex>` makes loading a signing key
as an encryption key an error instead of a silent reuse.

**`unsafe` in one place.** `windows_acl.rs` creates key files with an owner-only
ACL. The standard library can only set permissions after creation, which leaves
a window for another process. `unsafe` is denied everywhere else.
