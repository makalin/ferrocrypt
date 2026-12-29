# To do

## Before the first release

- [ ] Get CI green on Linux, macOS and Rust 1.88. None has been run yet.
- [ ] Remove the temporary file on Ctrl-C and SIGTERM. An interrupted `decrypt`
      currently leaves partial plaintext in a `.fcrypt-*.tmp` file.
- [ ] Fuzz each target for hours, not the 60 seconds CI spends, and keep the
      corpus.
- [ ] Freeze FCR1. Until then, warn that v0.x files may need re-encrypting.
- [ ] Enable private vulnerability reporting in the GitHub settings;
      `SECURITY.md` relies on it.
- [ ] Add a changelog.

## Before 1.0

- [ ] Independent audit of the format, `ferrocrypt-core` and `ferrocrypt-file`.
- [ ] Miri and sanitizer runs, especially for `windows_acl.rs`.
- [ ] Fault injection: full disk, failed rename, read errors mid-file.
- [ ] Timing analysis of password, MAC and key-file handling.
- [ ] Reproducible release builds; Windows and macOS code signing.
- [ ] Benchmarks on Linux and Apple Silicon.

## Features

- [ ] Password-protected key files. Today only file permissions protect them.
- [ ] `fcrypt rekey`: change a file's password or key without exposing plaintext.
- [ ] `fcrypt pubkey`: recover a public key from a private one.
- [ ] Encrypt to a recipient's public key. Needs a design for verifying keys.
- [ ] Progress display for large files.
- [ ] Warn about weak passwords when encrypting.
- [ ] Unicode normalisation of passwords. The same accented password can have
      different bytes on macOS and Windows. Must be settled before the freeze.
- [ ] Warn when a key file's ACL on Windows allows other users.
- [ ] Standard input and output for pipes. Streaming decryption would release
      plaintext before the end is verified, so it needs care.
- [ ] Process chunks in parallel for more throughput.
- [ ] Publish the crates; packages for winget, Homebrew and Linux.
- [ ] OS keychain, C ABI, hybrid post-quantum key establishment.
