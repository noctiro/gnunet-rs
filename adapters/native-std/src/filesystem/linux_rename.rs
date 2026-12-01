//! Kernel-enforced exclusive rename without a newer Android libc symbol.
use super::{Directory, unix::leaf};
use nix::NixPath;
use std::{ffi::OsStr, io, os::fd::AsRawFd};

#[expect(
    unsafe_code,
    reason = "renameat2 receives a live parent descriptor and two validated NUL-terminated leaves"
)]
pub(super) fn exclusive(parent: &Directory, from: &OsStr, to: &OsStr) -> io::Result<()> {
    leaf(from)?;
    leaf(to)?;
    let fd = parent.as_file().as_raw_fd();
    from.with_nix_path(|from| {
        to.with_nix_path(|to| {
            // SAFETY: Both C strings and the borrowed descriptor remain live
            // throughout the synchronous call; no ownership is transferred.
            if unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    fd,
                    from.as_ptr(),
                    fd,
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0
            {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        })
    })??
}
