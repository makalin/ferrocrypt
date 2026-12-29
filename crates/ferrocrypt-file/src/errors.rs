use std::{fmt, io, path::PathBuf};

/// Errors returned by `ferrocrypt-file`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading or writing failed.
    Io(io::Error),
    /// A primitive operation failed.
    Crypto(ferrocrypt_core::Error),
    /// The input does not start with the FCR1 magic bytes.
    NotFcr1,
    /// The format version is not implemented.
    UnsupportedVersion(u8),
    /// The algorithm suite is not implemented.
    UnsupportedSuite(u8),
    /// The key-derivation method is not implemented.
    UnsupportedKdf(u8),
    /// The header violates the format specification.
    MalformedHeader(&'static str),
    /// The header did not authenticate: wrong key or password, or a modified
    /// header. These cannot be told apart.
    WrongCredential,
    /// The file needs a password but a key was given.
    PasswordRequired,
    /// The file needs a key but a password was given.
    KeyRequired,
    /// A chunk did not authenticate: modified, reordered or truncated data.
    Corrupt {
        /// Index of the first bad chunk.
        chunk: u32,
    },
    /// The input exceeds the maximum number of chunks.
    TooLarge,
    /// The metadata exceeds [`MAX_METADATA_LEN`](crate::MAX_METADATA_LEN).
    MetadataTooLong,
    /// The destination exists and overwriting was not allowed.
    OutputExists(PathBuf),
    /// Input and output are the same file.
    SameFile,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Crypto(e) => e.fmt(f),
            Self::NotFcr1 => f.write_str("not an FCR1 encrypted file"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported FCR1 format version {v}"),
            Self::UnsupportedSuite(v) => write!(f, "unsupported algorithm suite {v}"),
            Self::UnsupportedKdf(v) => write!(f, "unsupported key-derivation method {v}"),
            Self::MalformedHeader(what) => write!(f, "malformed header: {what}"),
            Self::WrongCredential => {
                f.write_str("wrong key or password, or the file header was modified")
            }
            Self::PasswordRequired => {
                f.write_str("this file is encrypted with a password, not a key file")
            }
            Self::KeyRequired => {
                f.write_str("this file is encrypted with a key file, not a password")
            }
            Self::Corrupt { chunk } => write!(
                f,
                "file is corrupt, truncated or was tampered with (chunk {chunk})"
            ),
            Self::TooLarge => f.write_str("input is too large for the FCR1 format"),
            Self::MetadataTooLong => f.write_str("metadata is too long"),
            Self::OutputExists(p) => write!(f, "output already exists: {}", p.display()),
            Self::SameFile => f.write_str("input and output are the same file"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ferrocrypt_core::Error> for Error {
    fn from(e: ferrocrypt_core::Error) -> Self {
        Self::Crypto(e)
    }
}
