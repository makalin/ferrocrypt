use crate::{Error, Result, encoding, random_bytes};
use zeroize::Zeroizing;

/// A 256-bit symmetric encryption key.
///
/// Deliberately implements neither `Debug` nor `Clone`, and is wiped on drop.
/// Wiping cannot reach copies the compiler left in registers or stack slots,
/// or pages the operating system has swapped out.
///
/// ```compile_fail
/// let key = ferrocrypt_core::SecretKey::generate().unwrap();
/// println!("{key:?}"); // secrets are not printable
/// ```
/// ```compile_fail
/// let key = ferrocrypt_core::SecretKey::generate().unwrap();
/// let copy = key.clone(); // nor implicitly copyable
/// ```
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl SecretKey {
    /// Generates a key from the operating system CSPRNG.
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random_bytes()?)))
    }

    /// Wraps existing key bytes, which must be uniformly random. Use
    /// [`Argon2Params::derive`](crate::Argon2Params::derive) for passwords.
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        Self(bytes)
    }

    /// Borrows the raw key. Named so that every use stands out in review.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the key for storage in a key file. The result is **not**
    /// encrypted.
    pub fn to_key_file(&self) -> Zeroizing<String> {
        encoding::encode(encoding::SYMMETRIC_SECRET, self.0.as_slice())
    }

    /// Parses a key file written by [`to_key_file`](Self::to_key_file).
    pub fn from_key_file(text: &str) -> Result<Self> {
        encoding::decode(encoding::SYMMETRIC_SECRET, text).map(Self)
    }
}

/// A password. Not printable, not cloneable, wiped on drop.
///
/// Bytes are used exactly as given: no Unicode normalisation is applied.
pub struct Password(Zeroizing<Vec<u8>>);

impl Password {
    /// Maximum accepted length in bytes.
    pub const MAX_LEN: usize = 4096;

    /// Takes ownership of a password. Empty and oversized ones are rejected.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self> {
        let bytes = Zeroizing::new(bytes.into());
        if bytes.is_empty() {
            return Err(Error::InvalidParameter("password must not be empty"));
        }
        if bytes.len() > Self::MAX_LEN {
            return Err(Error::InvalidParameter("password is too long"));
        }
        Ok(Self(bytes))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Compares two passwords without leaking where they differ.
    pub fn matches(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SigningKey, VerifyingKey};

    #[test]
    fn key_file_round_trip() {
        let key = SecretKey::generate().unwrap();
        let text = key.to_key_file();
        let crlf = text.replace('\n', "\r\n");
        for t in [text.as_str(), text.trim_end(), &crlf] {
            let back = SecretKey::from_key_file(t).unwrap();
            assert_eq!(back.expose_secret(), key.expose_secret());
        }
    }

    #[test]
    fn key_types_are_not_interchangeable() {
        let symmetric = SecretKey::generate().unwrap().to_key_file();
        let signing = SigningKey::generate().unwrap();
        assert!(matches!(
            SecretKey::from_key_file(&signing.to_key_file()),
            Err(Error::WrongKeyType { .. })
        ));
        assert!(matches!(
            SigningKey::from_key_file(&symmetric),
            Err(Error::WrongKeyType { .. })
        ));
        assert!(matches!(
            VerifyingKey::from_key_file(&signing.to_key_file()),
            Err(Error::WrongKeyType { .. })
        ));
    }

    #[test]
    fn malformed_key_files_are_rejected() {
        let good = SecretKey::from_bytes(Zeroizing::new([0xab; 32])).to_key_file();
        let good = good.trim_end();
        let bad = [
            String::new(),
            "ferrocrypt-symmetric-secret-v1".into(),
            "ferrocrypt-symmetric-secret-v1:".into(),
            format!("{good}00"),
            good[..good.len() - 1].into(),
            format!(" {good}"),
            format!("{good}\n\n"),
            good.replace("ab", "AB"),
            good.replace("ab", "zz"),
            good.replace("v1", "v2"),
        ];
        for text in bad {
            assert!(
                matches!(SecretKey::from_key_file(&text), Err(Error::Malformed(_))),
                "accepted {text:?}"
            );
        }
    }

    #[test]
    fn password_rules() {
        assert!(Password::new("").is_err());
        assert!(Password::new(vec![b'x'; Password::MAX_LEN + 1]).is_err());
        let a = Password::new("a").unwrap();
        assert!(a.matches(&Password::new("a").unwrap()));
        assert!(!a.matches(&Password::new("b").unwrap()));
        assert!(!a.matches(&Password::new("aa").unwrap()));
    }
}
