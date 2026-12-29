# Threat model

## Assets

File contents, passwords, symmetric keys and Ed25519 private keys.

## Attacker

Can read, modify, replace, truncate and splice encrypted files, and can supply
arbitrary files, key files and signatures as input. Cannot run code or read
memory on the machine where `fcrypt` runs.

## Goals

| Goal | Mechanism |
|---|---|
| Contents stay confidential | XChaCha20-Poly1305 under a per-file key |
| Any modification is detected | header MAC; STREAM chunk authentication |
| Unverified plaintext is never published | temporary file, renamed only on success |
| Offline guessing is expensive | Argon2id, 256 MiB × 3 by default |
| Hostile files cannot exhaust memory or time | parser limits checked before allocation |
| A key cannot be used for the wrong purpose | typed keys, labelled key files, separate HKDF labels |
| A hostile file cannot drive the terminal | `inspect` escapes metadata |

## Not protected

- A compromised machine: malware, keyloggers, a hostile OS, memory forensics.
- Weak passwords or stolen key files. Key files are **not** encrypted; only file
  permissions protect them.
- File size, name, timestamps, and metadata given with `--metadata`.
- Replacement of an encrypted file by an older valid one (rollback).
- The origin of an encrypted file: anyone with the key can create one. Use
  signatures to establish who made it.
- Recovery of deleted plaintext. Decryption writes plaintext to a temporary file
  in the destination directory. It is deleted on failure and when `fcrypt` is
  interrupted (Ctrl-C; on Unix also SIGTERM and SIGHUP), but not wiped. A crash,
  a forced kill, power loss, or an interruption while one of those signals is
  ignored, as under `nohup`, can leave a `.fcrypt-*.tmp` file behind.
- Side channels beyond what the upstream crates provide. None were measured.

## Known limitations

- Secrets are wiped on drop, but copies may remain in registers, on the stack,
  in the standard library's stdin buffer, in swap, or in crash dumps.
- On Windows, decrypted files and their temporary files inherit the directory's
  permissions. Only key files get an owner-only ACL. `fcrypt` does not check the ACL
  of a key file it reads.
- "Never overwrite" and atomic replacement depend on the file system. Network
  and FAT file systems may offer weaker guarantees.
