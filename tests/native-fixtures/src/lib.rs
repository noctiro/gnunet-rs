//! Shared fixtures for native integration and unit tests.

use std::{
    io,
    path::{Path, PathBuf},
};

#[cfg(feature = "clock")]
pub mod clock;

/// Own a private native directory and remove its contents on drop.
#[derive(Debug)]
pub struct PrivateDirectory {
    path: PathBuf,
    _temporary: tempfile::TempDir,
}

impl PrivateDirectory {
    /// Path to the directory itself, including the private child on Windows.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Create private storage for files or local IPC endpoints. Prefer a short
/// writable parent so that Unix socket paths fit their native address limit.
pub fn private_directory() -> io::Result<PrivateDirectory> {
    let temporary = temporary_directory()?;
    #[cfg(windows)]
    let path = {
        use gnunet_native::filesystem::Directory;
        use std::ffi::OsStr;

        // A temp directory inherits the token's default owner. Create the
        // fixture itself with the explicit process user and private DACL.
        let name = OsStr::new("run");
        Directory::open(temporary.path())?.create_private_directory(name)?;
        temporary.path().join(name)
    };
    #[cfg(not(windows))]
    let path = temporary.path().to_owned();
    Ok(PrivateDirectory {
        path,
        _temporary: temporary,
    })
}

fn temporary_directory() -> io::Result<tempfile::TempDir> {
    #[cfg(unix)]
    {
        use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt};
        let mut builder = tempfile::Builder::new();
        builder.permissions(fs::Permissions::from_mode(0o700));
        match fs::canonicalize("/tmp").and_then(|parent| builder.tempdir_in(parent)) {
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotFound
                        | ErrorKind::PermissionDenied
                        | ErrorKind::ReadOnlyFilesystem
                ) =>
            {
                builder.tempdir_in(fs::canonicalize(std::env::temp_dir())?)
            }
            result => result,
        }
    }
    #[cfg(not(unix))]
    {
        tempfile::tempdir()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, thread};

    #[test]
    fn concurrent_owners_isolate_identical_names_and_clean_up_independently() -> io::Result<()> {
        let workers: Vec<_> = (0..8)
            .map(|index| {
                thread::spawn(move || {
                    let directory = private_directory()?;
                    fs::write(directory.path().join("state"), [index])?;
                    Ok::<_, io::Error>(directory)
                })
            })
            .collect();
        let directories = workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .map_err(|_| io::Error::other("fixture worker panicked"))?
            })
            .collect::<io::Result<Vec<_>>>()?;
        for (index, directory) in directories.into_iter().enumerate() {
            let path = directory.path().to_owned();
            assert_eq!(fs::read(path.join("state"))?, [index as u8]);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o700);
                assert_eq!(path.canonicalize()?, path);
                let _listener = std::os::unix::net::UnixListener::bind(path.join("ipc"))?;
            }
            drop(directory);
            assert!(!path.try_exists()?);
        }
        Ok(())
    }
}
