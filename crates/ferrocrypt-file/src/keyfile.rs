//! Reading and writing key and signature files.

use crate::{
    Error, Overwrite, Result,
    output::{Access, publish},
};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// Larger than any valid key or signature file.
const MAX_LEN: usize = 1024;

/// Writes secret text so that only the current user can read it: mode 0600 on
/// Unix, a protected single-entry ACL on Windows.
pub fn write_secret_file(path: &Path, text: &str, overwrite: Overwrite) -> Result<()> {
    publish(path, overwrite, Access::Secret, |f| {
        Ok(f.write_all(text.as_bytes())?)
    })
}

/// Writes non-secret text, such as a public key or signature, atomically.
pub fn write_public_file(path: &Path, text: &str, overwrite: Overwrite) -> Result<()> {
    publish(path, overwrite, Access::Public, |f| {
        Ok(f.write_all(text.as_bytes())?)
    })
}

/// Reads a small text file into memory that is wiped on drop.
pub fn read_text_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_LEN + 1));
    crate::format::read_chunk(&mut File::open(path)?, &mut buf, MAX_LEN + 1)?;
    let invalid = |m| Error::Io(io::Error::new(io::ErrorKind::InvalidData, m));
    if buf.len() > MAX_LEN {
        return Err(invalid("file is too large to be a key or signature"));
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| invalid("file is not a FerroCrypt key or signature"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Whether other users can access a secret file, judging by its Unix mode.
/// Always `false` on Windows, where ACLs are not evaluated.
pub fn is_exposed(path: &Path) -> Result<bool> {
    let metadata = std::fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(metadata.permissions().mode() & 0o077 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Ok(false)
    }
}
