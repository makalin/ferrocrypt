//! The one-line text encoding shared by key and signature files:
//! `<label>:<lowercase hex>\n`.
//!
//! The label states what the bytes are, so a key of one kind can never be
//! loaded as another.

use crate::{Error, Result};
use zeroize::Zeroizing;

/// (file label, human-readable name)
pub(crate) type Kind = (&'static str, &'static str);

pub(crate) const SYMMETRIC_SECRET: Kind =
    ("ferrocrypt-symmetric-secret-v1", "symmetric secret key");
pub(crate) const ED25519_SECRET: Kind = ("ferrocrypt-ed25519-secret-v1", "Ed25519 private key");
pub(crate) const ED25519_PUBLIC: Kind = ("ferrocrypt-ed25519-public-v1", "Ed25519 public key");
pub(crate) const ED25519_SIGNATURE: Kind = ("ferrocrypt-ed25519-signature-v1", "Ed25519 signature");

const KINDS: [Kind; 4] = [
    SYMMETRIC_SECRET,
    ED25519_SECRET,
    ED25519_PUBLIC,
    ED25519_SIGNATURE,
];

pub(crate) fn encode(kind: Kind, bytes: &[u8]) -> Zeroizing<String> {
    let hex = Zeroizing::new(base16ct::lower::encode_string(bytes));
    // Exact capacity: a reallocation would leave an unwiped copy behind.
    let mut out = Zeroizing::new(String::with_capacity(kind.0.len() + hex.len() + 2));
    out.push_str(kind.0);
    out.push(':');
    out.push_str(&hex);
    out.push('\n');
    out
}

pub(crate) fn decode<const N: usize>(kind: Kind, text: &str) -> Result<Zeroizing<[u8; N]>> {
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let (label, hex) = line
        .split_once(':')
        .ok_or(Error::Malformed("not a FerroCrypt key or signature file"))?;
    if label != kind.0 {
        return Err(match KINDS.iter().find(|k| k.0 == label) {
            Some(found) => Error::WrongKeyType {
                expected: kind.1,
                found: found.1,
            },
            None => Error::Malformed("unknown key or signature type"),
        });
    }
    let mut out = Zeroizing::new([0u8; N]);
    if hex.len() != N * 2 {
        return Err(Error::Malformed("key or signature has the wrong length"));
    }
    base16ct::lower::decode(hex, out.as_mut_slice())
        .map_err(|_| Error::Malformed("key or signature is not lowercase hex"))?;
    Ok(out)
}
