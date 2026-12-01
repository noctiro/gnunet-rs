//! Selected namespace ownership and a persistent cooperating-writer fence.

use super::{Directory, ExclusiveFile, FileIdentity, private_single_file_identity};
use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

/// An original directory and its verified selection under a canonical path.
/// Child operations use the held directory. Verification is a point-in-time
/// observation; callers exclude administrative namespace changes during use.
#[derive(Debug)]
pub struct BoundDirectory {
    directory: Directory,
    path: PathBuf,
    identity: FileIdentity,
}

impl BoundDirectory {
    /// Select an ordinary directory and qualify its owner and namespace permissions.
    ///
    /// # Errors
    /// Preserves native lookup errors and refuses an unqualified or changed selection.
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = Directory::open(path)?;
        #[cfg(unix)]
        let identity = directory.namespace_identity()?;
        #[cfg(windows)]
        let identity = {
            directory.validate_namespace()?;
            FileIdentity::of(directory.as_file())?
        };
        let path = fs::canonicalize(path)?;
        let owner = Self {
            directory,
            path,
            identity,
        };
        owner.verify()?;
        Ok(owner)
    }

    /// Borrow the original directory for relative child operations.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// Requalify the namespace and verify that its canonical path still selects the original.
    ///
    /// # Errors
    /// Returns native lookup or permission errors, or rejects a different directory.
    pub fn verify(&self) -> io::Result<()> {
        #[cfg(unix)]
        let same = Directory::open(&self.path)?.namespace_identity()? == self.identity;
        #[cfg(windows)]
        let same = {
            self.directory.validate_namespace()?;
            let selected = Directory::open(&self.path)?;
            FileIdentity::of(selected.as_file())? == self.identity
                && FileIdentity::of(self.directory.as_file())? == self.identity
        };
        if !same {
            return Err(io::Error::other("original namespace directory changed"));
        }
        Ok(())
    }

    /// Gain exclusive writer ownership through one private, single-link child.
    /// A missing child is created. It remains named when the lock is released.
    ///
    /// # Errors
    /// Preserves native selection and lock errors, including contention and policy refusal.
    pub fn lock_writer(self, name: OsString) -> io::Result<WriterNamespace> {
        let guard = match self.directory.open_file_for_update(&name) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.directory.create_private_file(&name)?
            }
            Err(error) => return Err(error),
        };
        let identity = private_single_file_identity(&guard)?;
        let guard = ExclusiveFile::try_lock(guard).map_err(io::Error::from)?;
        let owner = WriterNamespace {
            guard,
            identity,
            name,
            directory: self,
        };
        owner.verify()?;
        Ok(owner)
    }
}

/// Original directory selection and its private lock for cooperating writers.
/// The original lock handle pins the file identity and releases on drop.
#[derive(Debug)]
pub struct WriterNamespace {
    guard: ExclusiveFile,
    identity: FileIdentity,
    name: OsString,
    directory: BoundDirectory,
}

impl WriterNamespace {
    /// Borrow the original directory; the writer lock stays owned here.
    #[must_use]
    pub fn directory(&self) -> &Directory {
        self.directory.directory()
    }

    /// Requalify the original directory selection and the original named writer lock.
    ///
    /// # Errors
    /// Preserves native lookup and qualification failures and rejects replacement entries.
    pub fn verify(&self) -> io::Result<()> {
        self.directory.verify()?;
        verify_guard(
            self.directory(),
            &self.name,
            self.guard.as_file(),
            self.identity,
        )
    }
}

#[cfg(unix)]
fn verify_guard(
    directory: &Directory,
    name: &OsStr,
    _original: &File,
    expected: FileIdentity,
) -> io::Result<()> {
    // The original locked descriptor pins this inode. The selected entry can
    // supply identity, ownership, mode and link count in one no-follow check.
    directory.verify_private_child(name, expected)
}

#[cfg(windows)]
fn verify_guard(
    directory: &Directory,
    name: &OsStr,
    original: &File,
    expected: FileIdentity,
) -> io::Result<()> {
    let held = private_single_file_identity(original)?;
    if held != expected || FileIdentity::of(&directory.open_file(name)?)? != held {
        return Err(io::Error::other("original writer lock changed"));
    }
    Ok(())
}
