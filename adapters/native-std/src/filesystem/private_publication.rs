//! Exclusive publication in an app-owned namespace on Android.
use super::{Directory, ExclusiveFile, unix::leaf};
use nix::fcntl::renameat;
use std::{error::Error, ffi::OsStr, fmt, io};

/// Whether an atomic publication was issued. A refusal leaves the stage owned
/// by the caller; after an attempt the selected name may need recovery.
#[derive(Debug)]
pub enum RenameFailure {
    /// Publication was not issued, or the native destination collision was definitive.
    Refused(io::Error),
    /// Publication may have taken effect.
    Attempted(io::Error),
}

impl fmt::Display for RenameFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(error) => write!(f, "private publication refused: {error}"),
            Self::Attempted(error) => write!(f, "private publication outcome uncertain: {error}"),
        }
    }
}

impl Error for RenameFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        let (Self::Refused(error) | Self::Attempted(error)) = self;
        Some(error)
    }
}

/// Exclusive first publication in an owner-only directory. All cooperating
/// publishers use the original parent lock. Contention refuses the attempt with
/// `WouldBlock`. Callers exclude other mutations of the source and destination
/// names and administration of the parent.
pub struct PrivatePublication<'a> {
    directory: &'a Directory,
}

impl<'a> PrivatePublication<'a> {
    /// Qualify the original directory without changing it or blocking on a lock.
    pub fn new(directory: &'a Directory) -> io::Result<Self> {
        directory.validate_private()?;
        Ok(Self { directory })
    }

    #[cfg(target_os = "android")]
    pub(super) fn directory(&self) -> &'a Directory {
        self.directory
    }

    /// Rename a complete, held sibling directory into an absent slot. An
    /// attempted or completed rename never grants permission to retire the
    /// original stage name. The caller owns the parent naming barrier.
    #[cfg(target_os = "android")]
    pub fn publish_directory(
        &self,
        from: &OsStr,
        original: &Directory,
        to: &OsStr,
    ) -> Result<(), RenameFailure> {
        let verify = |name| {
            if self.directory.same_directory(name, original)? {
                Ok(())
            } else {
                Err(io::Error::other("prepared publication directory changed"))
            }
        };
        self.rename(from, to, || verify(from))?;
        verify(to).map_err(RenameFailure::Attempted)
    }

    #[cfg(target_os = "android")]
    pub(super) fn rename(
        &self,
        from: &OsStr,
        to: &OsStr,
        verify: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), RenameFailure> {
        self.rename_with(from, to, verify, |parent, from, to| {
            match super::linux_rename::exclusive(parent, from, to) {
                // Old Android kernels may stub the call; old filesystems can
                // reject the flag. Both leaves are valid, distinct siblings.
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
                    ) =>
                {
                    Ok(false)
                }
                result => result.map(|()| true),
            }
        })
    }

    fn rename_with(
        &self,
        from: &OsStr,
        to: &OsStr,
        verify: impl FnOnce() -> io::Result<()>,
        exclusive: impl FnOnce(&Directory, &OsStr, &OsStr) -> io::Result<bool>,
    ) -> Result<(), RenameFailure> {
        let parent = self.directory;
        leaf(from)
            .and_then(|()| leaf(to))
            .map_err(RenameFailure::Refused)?;
        if from == to {
            return Err(RenameFailure::Refused(io::ErrorKind::InvalidInput.into()));
        }
        let lock = parent
            .open_namespace_lock()
            .map_err(RenameFailure::Refused)?;
        let _lock =
            ExclusiveFile::try_lock(lock).map_err(|error| RenameFailure::Refused(error.into()))?;
        parent
            .validate_private()
            .and_then(|()| verify())
            .map_err(RenameFailure::Refused)?;
        match exclusive(parent, from, to) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(RenameFailure::Refused(error));
            }
            Err(error) => return Err(RenameFailure::Attempted(error)),
        }
        match parent.entry_info(to) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(RenameFailure::Refused(error)),
            Ok(_) => return Err(RenameFailure::Refused(io::ErrorKind::AlreadyExists.into())),
        }
        renameat(parent.as_file(), from, parent.as_file(), to)
            .map_err(|error| RenameFailure::Attempted(error.into()))
    }
}

#[cfg(test)]
mod tests;
