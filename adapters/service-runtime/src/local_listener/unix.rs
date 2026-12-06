//! Unix startup-only private bind, stale-path qualification and exact modes.
use super::PreparedLocalListener;
use crate::{CreatedPath, LocalListenerAccess, private_parents};
use nix::unistd::{Gid, getegid};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt, lchown},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::UnixStream;
impl LocalListenerAccess {
    fn modes(self) -> (u32, u32) {
        match self {
            Self::Owner => (0o700, 0o700),
            Self::Group => (0o770, 0o750),
            Self::Everyone => (0o777, 0o755),
        }
    }
}
fn commit_access(path: &Path, mode: u32, group: Option<Gid>) -> io::Result<()> {
    if let Some(group) = group
        && fs::symlink_metadata(path)?.gid() != group.as_raw()
    {
        lchown(path, None, Some(group.as_raw()))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn access_parents(path: &Path, mode: u32, group: Option<Gid>) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut component = PathBuf::new();
    for part in parent.components() {
        component.push(part.as_os_str());
        // FreeBSD reports EISDIR for mkdir("/"). Existing directories need
        // no creation syscall and must retain their current permissions.
        match fs::metadata(&component) {
            Ok(metadata) if metadata.is_dir() => continue,
            Ok(_) => return Err(io::ErrorKind::NotADirectory.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        match fs::DirBuilder::new().mode(0o700).create(&component) {
            Ok(()) => {
                // Keep the inherited group out until ownership is committed.
                // A retry must not mistake an unfinished parent for an existing one.
                if let Err(error) = commit_access(&component, mode, group) {
                    let _cleanup = fs::remove_dir(&component);
                    return Err(error);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                ) =>
            {
                if !fs::metadata(&component)?.is_dir() {
                    return Err(io::ErrorKind::NotADirectory.into());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
pub(super) async fn prepare(
    path: PathBuf,
    access: LocalListenerAccess,
    backlog: i32,
) -> io::Result<PreparedLocalListener> {
    let (socket_mode, parent_mode) = access.modes();
    // A new inode can inherit its parent's GID. Group admission checks the
    // service's effective GID, so assign that same group before granting access.
    let group = (access == LocalListenerAccess::Group).then(getegid);
    if access == LocalListenerAccess::default() {
        private_parents(&path)?;
    } else {
        access_parents(&path, parent_mode, group)?;
    }
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            let observed = (metadata.dev(), metadata.ino());
            match tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&path)).await {
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    let old = CreatedPath::from_observed(path.clone(), observed.0, observed.1);
                    old.remove()?;
                }
                Ok(Ok(_)) => return Err(io::ErrorKind::AddrInUse.into()),
                Ok(Err(error)) => return Err(error),
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let prepared = crate::activation::unix::bind_private_checked(&path, backlog, |owner| {
        commit_access(owner.path(), socket_mode, group)
    })?;
    Ok(PreparedLocalListener {
        socket: prepared.listener.into(),
        path: prepared.path,
        warnings: prepared.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::{PathBuf, access_parents, fs, getegid, io};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};

    #[test]
    fn newly_created_group_parent_uses_the_service_group() -> io::Result<()> {
        let service_group = getegid();
        let groups = std::process::Command::new("id").arg("-G").output()?;
        if !groups.status.success() {
            return Err(io::Error::other("id -G did not report the fixture groups"));
        }
        let Some(other_group) = String::from_utf8_lossy(&groups.stdout)
            .split_ascii_whitespace()
            .filter_map(|group| group.parse::<u32>().ok())
            .find(|group| *group != service_group.as_raw())
        else {
            return Ok(());
        };
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _cleanup = fs::remove_dir_all(&self.0);
            }
        }
        let mut nonce = [0; 8];
        gnunet_native::entropy::fill(&mut nonce)?;
        let root =
            std::env::temp_dir().join(format!("gn-arm-group-{:x}", u64::from_ne_bytes(nonce)));
        fs::create_dir(&root)?;
        let root = Scratch(root);
        lchown(&root.0, None, Some(other_group))?;
        // Linux normally needs setgid to inherit the parent GID. Darwin can
        // clear the bit for an unprivileged caller and still inherit the GID.
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o2755))?;
        let original = fs::metadata(&root.0)?;
        if original.gid() != other_group {
            return Err(io::Error::other(format!(
                "fixture parent GID is {}, expected {other_group}",
                original.gid()
            )));
        }
        let child = root.0.join("owned");
        access_parents(&child.join("listener"), 0o750, Some(service_group))?;
        let current = fs::metadata(&root.0)?;
        let created = fs::metadata(child)?;
        if (current.dev(), current.ino(), current.gid(), current.mode())
            != (
                original.dev(),
                original.ino(),
                original.gid(),
                original.mode(),
            )
            || created.gid() != service_group.as_raw()
            || created.mode() & 0o7777 != 0o750
        {
            return Err(io::Error::other(format!(
                "existing parent changed from {}/{:o} to {}/{:o}, or new parent has {}/{:o} instead of {}/750 (GID/mode)",
                original.gid(),
                original.mode() & 0o7777,
                current.gid(),
                current.mode() & 0o7777,
                created.gid(),
                created.mode() & 0o7777,
                service_group.as_raw()
            )));
        }
        Ok(())
    }
}
