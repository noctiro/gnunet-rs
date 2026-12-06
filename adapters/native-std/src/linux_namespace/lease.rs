//! Type-checked ownership of Linux network namespace descriptors.

use nix::{
    fcntl::{FcntlArg, FdFlag, fcntl},
    sys::statfs::{NSFS_MAGIC, fstatfs},
};
use std::{
    fs::File,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
};

/// An original Linux network namespace pinned by a close-on-exec descriptor.
/// A lease keeps the namespace alive but grants no capabilities. Other live
/// descriptors, processes or sockets can independently retain the namespace.
#[derive(Debug)]
pub struct NamespaceLease(OwnedFd);

impl NamespaceLease {
    /// Hold the calling thread's current network namespace.
    ///
    /// # Errors
    /// Preserves procfs open and native namespace-type errors.
    pub fn current() -> io::Result<Self> {
        Self::try_from(OwnedFd::from(File::open("/proc/thread-self/ns/net")?))
    }
}

impl AsFd for NamespaceLease {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl TryFrom<OwnedFd> for NamespaceLease {
    type Error = io::Error;

    /// Consume an nsfs descriptor and check its namespace type in the kernel.
    /// Set close-on-exec if the transferred descriptor was inheritable.
    #[expect(
        unsafe_code,
        reason = "The namespace type ioctl borrows a live descriptor and takes no output buffer"
    )]
    fn try_from(fd: OwnedFd) -> io::Result<Self> {
        let flags = FdFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFD)?);
        if !flags.contains(FdFlag::FD_CLOEXEC) {
            fcntl(&fd, FcntlArg::F_SETFD(flags | FdFlag::FD_CLOEXEC))?;
        }
        if fstatfs(&fd)?.filesystem_type() != NSFS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Linux nsfs descriptor required",
            ));
        }
        // SAFETY: NS_GET_NSTYPE takes no pointer and the descriptor stays live.
        let kind = unsafe { libc::ioctl(fd.as_raw_fd(), libc::NS_GET_NSTYPE) };
        if kind < 0 {
            return Err(io::Error::last_os_error());
        }
        if kind != libc::CLONE_NEWNET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Linux network namespace descriptor required",
            ));
        }
        Ok(Self(fd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn captured_lease_tracks_the_calling_thread_and_refuses_other_namespace_types() -> io::Result<()>
    {
        let current = NamespaceLease::current()?;
        let duplicate = File::from(current.as_fd().try_clone_to_owned()?);
        let expected = File::open("/proc/thread-self/ns/net")?.metadata()?;
        let actual = duplicate.metadata()?;
        assert_eq!(
            (actual.dev(), actual.ino()),
            (expected.dev(), expected.ino())
        );
        for path in ["/proc/thread-self/ns/mnt", "/dev/null"] {
            let other = OwnedFd::from(File::open(path)?);
            let refusal = NamespaceLease::try_from(other).err();
            assert_eq!(
                refusal.as_ref().map(io::Error::kind),
                Some(io::ErrorKind::InvalidInput)
            );
        }
        Ok(())
    }
}
