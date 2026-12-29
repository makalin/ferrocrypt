//! FCR1: authenticated, chunked file encryption for FerroCrypt.
//!
//! [`encrypt_file`] and [`decrypt_file`] are the safe entry points. They write
//! to a temporary file next to the destination and only rename it into place
//! after the whole operation, including authentication of the final chunk, has
//! succeeded.
//!
//! The format is specified in `docs/file-format.md`. **Neither the format nor
//! this implementation has been independently audited.**

mod decrypt;
mod encrypt;
mod errors;
mod format;
mod keyfile;
mod output;
#[cfg(windows)]
mod windows_acl;

pub use decrypt::{decrypt_file, decrypt_stream, inspect_file};
pub use encrypt::{EncryptOptions, encrypt_file, encrypt_stream};
pub use errors::Error;
pub use format::{CHUNK_LEN, FileInfo, Header, KeySource, MAX_METADATA_LEN};
pub use keyfile::{is_exposed, read_text_file, write_public_file, write_secret_file};
pub use output::{is_same_file, remove_temporary_files_and_exit};

use ferrocrypt_core::{Password, SecretKey};

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// What a file is encrypted with.
#[derive(Clone, Copy)]
pub enum Credential<'a> {
    /// A random 256-bit key.
    Key(&'a SecretKey),
    /// A password, stretched with Argon2id.
    Password(&'a Password),
}

/// Whether an existing destination may be replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overwrite {
    /// Fail if the destination exists.
    #[default]
    Never,
    /// Atomically replace the destination, but only on success.
    Replace,
}
