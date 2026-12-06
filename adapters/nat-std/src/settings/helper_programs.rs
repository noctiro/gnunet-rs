//! Deployment paths for the discovery provider's observer and sender.
use crate::helpers::Paths;
use std::{
    io,
    path::{Path, PathBuf},
};

/// Explicit authority to use the installed NAT observer and sender programs.
///
/// The deployment supplies the trusted helper files and keeps their paths
/// under its control throughout service execution. Native authority is
/// established by the deployment and exercised by the original helpers.
#[derive(Debug)]
pub struct HelperPrograms {
    pub(crate) paths: Paths,
}

impl HelperPrograms {
    /// Select the installed observer and sender by separate absolute paths.
    ///
    /// Resolves both paths to regular executables. The deployment owns the
    /// files, their containing directories and the helpers' native permissions.
    pub fn new(server: PathBuf, client: PathBuf) -> io::Result<Self> {
        let server = installed_program(&server)?;
        let client = installed_program(&client)?;
        if server == client {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NAT observer and sender require separate executables",
            ));
        }
        Ok(Self {
            paths: Paths { server, client },
        })
    }
}

fn installed_program(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NAT helper requires an absolute executable path",
        ));
    }
    let path = path.canonicalize()?;
    let metadata = path.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NAT helper requires a regular executable file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "NAT helper requires execute permission",
            ));
        }
    }
    #[cfg(windows)]
    if !path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows NAT helper requires an .exe file",
        ));
    }
    Ok(path)
}
