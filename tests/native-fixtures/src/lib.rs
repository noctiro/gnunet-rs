//! Shared fixtures for native integration and unit tests.

#[cfg(feature = "clock")]
pub mod clock;
pub use tempfile::TempDir;

/// Own an exclusively created directory until drop. Prefer a short parent for
/// Unix sockets; sandboxed apps can use their own writable temp directory.
pub fn private_directory() -> std::io::Result<TempDir> {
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
