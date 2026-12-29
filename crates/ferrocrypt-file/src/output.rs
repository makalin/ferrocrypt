//! Atomic publication of output files.

use crate::{Error, Overwrite, Result};
use std::{fs::File, io, path::Path};
use tempfile::{Builder, NamedTempFile};

/// Who should be able to read an output file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Default permissions.
    Public,
    /// Owner-only on Unix; inherits the directory's ACL on Windows.
    Plaintext,
    /// Owner-only everywhere.
    Secret,
}

/// Runs `write` on a temporary file in the destination directory, then syncs
/// and renames it into place. On any failure the temporary file is removed
/// and the destination is left untouched.
pub(crate) fn publish<T>(
    dest: &Path,
    overwrite: Overwrite,
    access: Access,
    write: impl FnOnce(&mut File) -> Result<T>,
) -> Result<T> {
    // Fail before doing expensive work; the rename below re-checks atomically.
    if overwrite == Overwrite::Never && dest.symlink_metadata().is_ok() {
        return Err(Error::OutputExists(dest.to_path_buf()));
    }
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut temp = create_temp(dir, access)?;
    let value = write(temp.as_file_mut())?;
    temp.as_file().sync_all()?;

    match overwrite {
        Overwrite::Replace => temp.persist(dest),
        Overwrite::Never => temp.persist_noclobber(dest),
    }
    .map_err(|e| {
        if overwrite == Overwrite::Never && e.error.kind() == io::ErrorKind::AlreadyExists {
            Error::OutputExists(dest.to_path_buf())
        } else {
            Error::Io(e.error)
        }
    })?;

    // Make the rename itself durable. Best effort: the data is already safe,
    // and some file systems do not support syncing a directory.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(value)
}

fn create_temp(dir: &Path, access: Access) -> io::Result<NamedTempFile> {
    let mut builder = Builder::new();
    builder.prefix(".fcrypt-").suffix(".tmp");
    #[cfg(unix)]
    if access == Access::Public {
        use std::os::unix::fs::PermissionsExt;
        // Subject to the umask. Without this, tempfile uses 0600.
        builder.permissions(std::fs::Permissions::from_mode(0o666));
    }
    #[cfg(windows)]
    if access == Access::Secret {
        return builder.make_in(dir, crate::windows_acl::create_owner_only);
    }
    builder.tempfile_in(dir)
}

/// Whether two paths currently name the same existing file, seen through
/// symbolic links, relative components and case-insensitive file systems.
pub fn is_same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// Rejects operations that would replace their own input.
pub(crate) fn refuse_same_file(input: &Path, output: &Path) -> Result<()> {
    if is_same_file(input, output) {
        return Err(Error::SameFile);
    }
    Ok(())
}
