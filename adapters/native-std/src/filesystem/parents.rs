use std::{io, path::Path};

/// Create missing parent directories with mode 0700; existing directories keep
/// their permissions. Existing path components follow normal OS path resolution.
/// A parentless relative path uses the current directory.
///
/// # Errors
/// Returns the native error if the parent directory cannot be prepared.
#[cfg(unix)]
pub fn private_parents(path: &Path) -> io::Result<()> {
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    DirBuilder::new().recursive(true).mode(0o700).create(parent)
}

/// Create missing parents with protected owner-only native ACLs. Existing
/// directories retain their ACLs, and the final parent must satisfy the native
/// access checks. The caller controls namespace replacement.
///
/// # Errors
/// Returns the original filesystem or access-check error.
#[cfg(windows)]
pub fn private_parents(path: &Path) -> io::Result<()> {
    crate::local_path::prepare_parents(path, crate::local_path::EndpointAccess::Owner)
}
