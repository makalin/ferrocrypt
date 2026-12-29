//! Atomic publication of output files.

use crate::{Error, Overwrite, Result};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};
use tempfile::{Builder, NamedTempFile};

/// Temporary files that currently exist. Held locked while one is created or
/// renamed, so that [`remove_temporary_files_and_exit`] never misses one.
static LIVE: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn live() -> MutexGuard<'static, Vec<PathBuf>> {
    LIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A temporary file listed in [`LIVE`] for as long as it exists.
struct Temp {
    // Fields drop in this order: delete the file, then forget its path.
    file: NamedTempFile,
    entry: Entry,
}

struct Entry(PathBuf);
impl Drop for Entry {
    fn drop(&mut self) {
        live().retain(|p| *p != self.0);
    }
}

/// Removes the temporary files of all operations in progress in this process,
/// then exits with `code`.
///
/// For use when the process is interrupted, since destructors do not run then.
/// Call it from an ordinary thread, **not** from inside a Unix signal handler:
/// it takes a lock and allocates. An output that is just being renamed into
/// place is completed first; no other output appears.
pub fn remove_temporary_files_and_exit(code: i32) -> ! {
    // Never unlocked: other threads can no longer create or publish files.
    let live = live();
    remove_all(&live);
    std::process::exit(code)
}

fn remove_all(paths: &[PathBuf]) {
    for path in paths {
        // Nothing useful can be done about a failure while exiting.
        let _ = std::fs::remove_file(path);
    }
}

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
    let value = write(temp.file.as_file_mut())?;
    temp.file.as_file().sync_all()?;

    let Temp { file, entry } = temp;
    let renamed = {
        let _live = live();
        match overwrite {
            Overwrite::Replace => file.persist(dest),
            Overwrite::Never => file.persist_noclobber(dest),
        }
    };
    let renamed = renamed.map_err(|e| {
        if overwrite == Overwrite::Never && e.error.kind() == io::ErrorKind::AlreadyExists {
            Error::OutputExists(dest.to_path_buf())
        } else {
            Error::Io(e.error)
        }
    });
    drop(entry);
    renamed?;

    // Make the rename itself durable. Best effort: the data is already safe,
    // and some file systems do not support syncing a directory.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(value)
}

fn create_temp(dir: &Path, access: Access) -> io::Result<Temp> {
    let mut live = live();
    let file = create_file(dir, access)?;
    let path = file.path().to_path_buf();
    live.push(path.clone());
    Ok(Temp {
        file,
        entry: Entry(path),
    })
}

fn create_file(dir: &Path, access: Access) -> io::Result<NamedTempFile> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn listed_in(dir: &Path) -> Vec<PathBuf> {
        let mut paths = live().clone();
        paths.retain(|p| p.starts_with(dir));
        paths
    }

    #[test]
    fn open_temporary_files_are_listed_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        for access in [Access::Public, Access::Plaintext, Access::Secret] {
            let mut temp = create_temp(dir.path(), access).unwrap();
            temp.file.write_all(b"partial").unwrap();
            let paths = listed_in(dir.path());
            assert_eq!(paths, [temp.file.path()]);
            // While still open, as when interrupted.
            remove_all(&paths);
            assert!(!paths[0].exists());
            drop(temp);
            assert!(listed_in(dir.path()).is_empty());
        }
    }

    #[test]
    fn finished_operations_are_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("out");
        let run = |overwrite, result: Result<()>| {
            publish(&dest, overwrite, Access::Public, |_| {
                assert_eq!(listed_in(dir.path()).len(), 1);
                result
            })
        };
        run(Overwrite::Never, Ok(())).unwrap();
        run(Overwrite::Replace, Err(Error::SameFile)).unwrap_err();
        // The rename itself fails: the destination appears in the meantime.
        let late = dir.path().join("late");
        publish(&late, Overwrite::Never, Access::Public, |_| {
            Ok(std::fs::write(&late, b"other")?)
        })
        .unwrap_err();
        assert_eq!(std::fs::read(&late).unwrap(), b"other");
        assert!(listed_in(dir.path()).is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
