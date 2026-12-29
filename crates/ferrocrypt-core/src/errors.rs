use std::{fmt, io};

/// Errors returned by `ferrocrypt-core`.
///
/// Messages never contain secret material.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The operating system random number generator failed.
    Rng,
    /// Authentication failed: wrong key, wrong associated data, or modified
    /// ciphertext. These cases are deliberately not distinguished.
    Authentication,
    /// A signature did not verify.
    InvalidSignature,
    /// Input was not in the expected encoding.
    Malformed(&'static str),
    /// The envelope names an algorithm suite this version does not implement.
    UnsupportedSuite(u8),
    /// A parameter is outside the permitted range.
    InvalidParameter(&'static str),
    /// A key of one kind was supplied where another kind is required.
    WrongKeyType {
        /// The kind of data that was required.
        expected: &'static str,
        /// The kind of data that was found.
        found: &'static str,
    },
    /// A public key is a low-order point and offers no security.
    WeakPublicKey,
    /// The key-derivation memory could not be allocated.
    OutOfMemory,
    /// The message exceeds what the algorithm can process.
    MessageTooLong,
    /// Reading the input failed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rng => f.write_str("operating system random number generator failed"),
            Self::Authentication => {
                f.write_str("authentication failed (wrong key or modified data)")
            }
            Self::InvalidSignature => f.write_str("signature verification failed"),
            Self::Malformed(what) => write!(f, "malformed input: {what}"),
            Self::UnsupportedSuite(id) => write!(f, "unsupported algorithm suite {id}"),
            Self::InvalidParameter(what) => write!(f, "invalid parameter: {what}"),
            Self::WrongKeyType { expected, found } => {
                write!(f, "wrong key type: expected {expected}, found {found}")
            }
            Self::WeakPublicKey => f.write_str("public key is weak (low-order point)"),
            Self::OutOfMemory => f.write_str("not enough memory for key derivation"),
            Self::MessageTooLong => f.write_str("message too long"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
