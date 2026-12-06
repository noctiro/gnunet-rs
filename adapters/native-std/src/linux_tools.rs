//! Package-provided or conventional Linux network administration commands.

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

/// A command launched directly by a privileged Linux network helper.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkTool {
    /// Linux route and policy rule administration.
    Ip,
    /// IPv4 packet filter administration.
    Iptables,
    /// IPv6 packet filter administration.
    Ip6tables,
    /// Runtime kernel parameter administration.
    Sysctl,
}

impl NetworkTool {
    /// Resolve a fixed executable path without consulting the caller's `PATH`.
    ///
    /// Packagers may provide absolute `GNUNET_BUILD_LINUX_*` paths at build
    /// time. Their enclosing directories must be under administrator control.
    /// When unset, the conventional system paths are tried in order.
    ///
    /// # Errors
    ///
    /// Returns an error if an explicitly packaged path is invalid or if no
    /// candidate is a root-owned executable regular file protected from group
    /// and other users' writes. An explicit path is never replaced by a fallback.
    pub fn resolve(self) -> io::Result<&'static Path> {
        let (packaged, defaults): (_, &[&str]) = match self {
            Self::Ip => (
                option_env!("GNUNET_BUILD_LINUX_IP"),
                &["/sbin/ip", "/usr/sbin/ip", "/bin/ip"],
            ),
            Self::Iptables => (
                option_env!("GNUNET_BUILD_LINUX_IPTABLES"),
                &["/sbin/iptables", "/usr/sbin/iptables"],
            ),
            Self::Ip6tables => (
                option_env!("GNUNET_BUILD_LINUX_IP6TABLES"),
                &["/sbin/ip6tables", "/usr/sbin/ip6tables"],
            ),
            Self::Sysctl => (
                option_env!("GNUNET_BUILD_LINUX_SYSCTL"),
                &["/sbin/sysctl", "/usr/sbin/sysctl"],
            ),
        };
        resolve(packaged, defaults)
    }
}

fn resolve(packaged: Option<&'static str>, defaults: &[&'static str]) -> io::Result<&'static Path> {
    if let Some(packaged) = packaged {
        let path = Path::new(packaged);
        if !path.is_absolute()
            || path.file_name().is_none()
            || path.components().any(|part| part == Component::ParentDir)
            || packaged.as_bytes().contains(&0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("network tool requires an absolute executable path: {packaged:?}"),
            ));
        }
        verify(path)?;
        return Ok(path);
    }

    let mut first_refusal = None;
    for path in defaults.iter().copied().map(Path::new) {
        match verify(path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                first_refusal.get_or_insert(error);
            }
        }
    }
    Err(first_refusal.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no network administration tool at {defaults:?}"),
        )
    }))
}

fn verify(path: &Path) -> io::Result<()> {
    // Keep the original path: multicall executables select by invocation name.
    let metadata = fs::metadata(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.mode() & 0o111 == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "not a root-owned, protected executable file: {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::resolve;
    use std::{io, path::Path};

    #[test]
    fn a_packaged_tool_keeps_its_invocation_name_and_never_falls_back() -> io::Result<()> {
        assert_eq!(resolve(Some("/bin/sh"), &[])?, Path::new("/bin/sh"));
        let rejected = resolve(Some("/dev/null"), &["/bin/sh"]);
        assert!(matches!(rejected, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
        let fallback = resolve(None, &["/dev/null", "/bin/sh"])?;
        assert_eq!(fallback, Path::new("/bin/sh"));
        Ok(())
    }

    #[test]
    fn packaged_paths_cannot_use_relative_or_parent_components() {
        for invalid in ["", "/", "sh", "/bin/../bin/sh", "/bin/\0sh"] {
            let rejected = resolve(Some(invalid), &["/bin/sh"]);
            assert!(matches!(rejected, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
        }
    }
}
