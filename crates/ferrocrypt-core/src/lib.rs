//! Typed, misuse-resistant building blocks for FerroCrypt.
//!
//! This crate contains no cryptographic mathematics of its own. It composes
//! established upstream implementations behind an API that generates nonces
//! itself, only offers authenticated encryption, and gives every purpose its
//! own key type.
//!
//! **This code has not been independently audited.**
//!
//! ```
//! use ferrocrypt_core::{SealedBox, SecretKey};
//!
//! # fn main() -> Result<(), ferrocrypt_core::Error> {
//! let key = SecretKey::generate()?;
//! let sealed = SealedBox::seal(&key, b"hello, ferrocrypt", b"document:v1")?;
//! let opened = SealedBox::open(&key, &sealed, b"document:v1")?;
//! assert_eq!(opened.as_slice(), b"hello, ferrocrypt");
//! # Ok(())
//! # }
//! ```

mod aead;
mod agree;
mod encoding;
mod errors;
mod hash;
mod kdf;
mod keys;
mod sign;

pub use aead::SealedBox;
pub use agree::{AgreementPublicKey, AgreementSecretKey, Role};
pub use errors::Error;
pub use hash::{Digest, HashAlgorithm, Hasher};
pub use kdf::{Argon2Params, hkdf_sha256};
pub use keys::{Password, SecretKey};
pub use sign::{Signature, SigningKey, VerifyingKey};

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Fills an array with bytes from the operating system CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Rng)?;
    Ok(out)
}
