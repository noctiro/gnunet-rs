//! Raw device ownership, including native interface lifetime responsibilities.
use std::{
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
};
#[cfg(target_os = "freebsd")]
#[derive(Debug)]
pub(crate) struct InterfaceOwner {
    pub(crate) lease: crate::platform::InterfaceLease,
    defer: bool,
}

#[cfg(target_os = "freebsd")]
impl InterfaceOwner {
    pub(crate) fn retire(
        self,
    ) -> Result<Option<crate::recovery::Journal>, crate::InterfaceCleanupError> {
        if self.defer {
            Err(self.lease.deferred())
        } else {
            self.lease.retire()
        }
    }

    pub(crate) fn deferred(self) -> crate::InterfaceCleanupError {
        self.lease.deferred()
    }
}

/// One native descriptor and its interface cleanup responsibility. Transferring
/// this owner never leaves a persistent interface's cleanup attached elsewhere.
/// Close all independently duplicated descriptors before closing a manually
/// managed FreeBSD device: native interface destruction can wait for open users.
/// Explicit close is required for persistent interface destruction; Drop only
/// releases native descriptors and never waits for other device users.
#[derive(Debug)]
#[must_use]
pub struct DeviceHandle {
    // Field order releases packet I/O before the administrative socket on drop.
    fd: OwnedFd,
    #[cfg(target_os = "freebsd")]
    interface: Option<InterfaceOwner>,
}
impl DeviceHandle {
    #[cfg(target_os = "freebsd")]
    pub(crate) fn recovery_parts(
        &mut self,
    ) -> io::Result<(&OwnedFd, &mut crate::platform::InterfaceLease)> {
        let owner = self.interface.as_mut().ok_or(io::ErrorKind::NotConnected)?;
        Ok((&self.fd, &mut owner.lease))
    }
    /// Original persistent FreeBSD selector. Persist it privately and durably
    /// before packet use when restart recovery is required. Transient and
    /// externally owned interfaces have no recovery selector.
    #[cfg(target_os = "freebsd")]
    #[must_use]
    pub fn recovery_record(&self) -> Option<&crate::recovery::Record> {
        self.interface().and_then(|lease| lease.recovery.as_deref())
    }

    #[cfg(target_os = "freebsd")]
    pub(crate) fn with_interface(fd: OwnedFd, lease: crate::platform::InterfaceLease) -> Self {
        Self::with_owner(
            fd,
            InterfaceOwner {
                lease,
                defer: false,
            },
        )
    }
    #[cfg(target_os = "freebsd")]
    pub(crate) fn with_owner(fd: OwnedFd, interface: InterfaceOwner) -> Self {
        Self {
            fd,
            interface: Some(interface),
        }
    }
    #[cfg(target_os = "freebsd")]
    pub(crate) fn interface(&self) -> Option<&crate::platform::InterfaceLease> {
        self.interface.as_ref().map(|owner| &owner.lease)
    }
    #[cfg(target_os = "freebsd")]
    pub(crate) fn interface_mut(&mut self) -> Option<&mut crate::platform::InterfaceLease> {
        self.interface.as_mut().map(|owner| &mut owner.lease)
    }
    #[cfg(target_os = "freebsd")]
    pub(crate) fn into_managed(self) -> Result<(OwnedFd, InterfaceOwner), Self> {
        match self {
            Self {
                fd,
                interface: Some(owner),
            } => Ok((fd, owner)),
            unmanaged => Err(unmanaged),
        }
    }
    pub(crate) fn from_fd(fd: OwnedFd) -> Self {
        Self {
            fd,
            #[cfg(target_os = "freebsd")]
            interface: None,
        }
    }
    pub(crate) fn fd(&self) -> &OwnedFd {
        &self.fd
    }
    pub(crate) fn defer_interface_cleanup(&mut self) {
        #[cfg(target_os = "freebsd")]
        if let Some(owner) = self.interface.as_mut() {
            owner.defer = true;
        }
    }
    /// Whether this owner retains interface cleanup after closing the descriptor.
    /// A tracked FreeBSD transient interface observes the driver's final-close
    /// removal. A manual interface requires explicit destruction.
    #[must_use]
    pub const fn requires_interface_cleanup(&self) -> bool {
        #[cfg(target_os = "freebsd")]
        {
            self.interface.is_some()
        }
        #[cfg(not(target_os = "freebsd"))]
        {
            false
        }
    }
    /// Extract the FD only when this owner has no separate interface cleanup.
    ///
    /// # Errors
    /// Returns the unchanged owner in [`IntoFdError`] when separate interface
    /// cleanup is required. No resource is closed on refusal.
    pub fn try_into_fd(self) -> Result<OwnedFd, IntoFdError> {
        if self.requires_interface_cleanup() {
            return Err(IntoFdError { handle: self });
        }
        Ok(self.fd)
    }
    /// One FD close, then any required original interface destruction. Failure
    /// retains independent errors in DeviceCleanupError. No FD close is retried.
    ///
    /// # Errors
    /// Returns an [`io::Error`] containing [`DeviceCleanupError`] on descriptor
    /// or interface cleanup failure. Interface cleanup can be retried through
    /// its retained owner; a descriptor close is never retried.
    pub fn close(self) -> io::Result<()> {
        #[cfg(target_os = "freebsd")]
        return self.retire().map(drop);
        #[cfg(not(target_os = "freebsd"))]
        nix::unistd::close(self.fd).map_err(|error| {
            let cause = DeviceCleanupError::Descriptor(error.into());
            io::Error::new(cause.primary().kind(), cause)
        })
    }
    #[cfg(target_os = "freebsd")]
    pub(crate) fn retire(self) -> io::Result<Option<crate::recovery::Journal>> {
        let fd = nix::unistd::close(self.fd).map_err(Into::into);
        let interface = self.interface.map_or(Ok(None), InterfaceOwner::retire);
        finish_freebsd_close(fd, interface)
    }
    pub(crate) fn setup_error(self, error: io::Error) -> io::Error {
        match self.cleanup_after_setup(error) {
            Ok(error) => error,
            Err(cause) => io::Error::new(cause.error().kind(), cause),
        }
    }
    pub(crate) fn cleanup_after_setup(
        self,
        error: io::Error,
    ) -> Result<io::Error, DeviceSetupError> {
        setup_failure(error, self.close())
    }
}

pub(crate) fn setup_failure(
    error: io::Error,
    cleanup: io::Result<()>,
) -> Result<io::Error, DeviceSetupError> {
    match cleanup {
        Ok(()) => Ok(error),
        Err(cleanup) => Err(DeviceSetupError { error, cleanup }),
    }
}

#[cfg(target_os = "freebsd")]
pub(crate) fn finish_freebsd_close(
    fd: io::Result<()>,
    interface: Result<Option<crate::recovery::Journal>, crate::InterfaceCleanupError>,
) -> io::Result<Option<crate::recovery::Journal>> {
    let error = match (fd, interface) {
        (Ok(()), Ok(checkpoint)) => return Ok(checkpoint),
        (Err(fd), Ok(_)) => DeviceCleanupError::Descriptor(fd),
        (Ok(()), Err(interface)) => DeviceCleanupError::Interface(interface),
        (Err(fd), Err(interface)) => DeviceCleanupError::Both { fd, interface },
    };
    Err(io::Error::new(error.primary().kind(), error))
}

impl AsFd for DeviceHandle {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl AsRawFd for DeviceHandle {
    fn as_raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
}

/// FD extraction was refused; the original complete device owner remains live.
#[derive(Debug)]
#[must_use]
pub struct IntoFdError {
    handle: DeviceHandle,
}
impl IntoFdError {
    /// Recover the unchanged owner, including its interface cleanup obligation.
    pub fn into_handle(self) -> DeviceHandle {
        self.handle
    }
}
impl std::fmt::Display for IntoFdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("device descriptor cannot be separated from its interface cleanup")
    }
}
impl std::error::Error for IntoFdError {}

/// Independent failures or deferred cleanup from one device close. A retained interface error
/// also owns the remaining explicit cleanup capability; its retry is caller-led.
#[derive(Debug)]
#[non_exhaustive]
#[must_use]
pub enum DeviceCleanupError {
    /// Only the original descriptor close failed.
    Descriptor(io::Error),
    /// Only persistent interface destruction failed.
    #[cfg(target_os = "freebsd")]
    Interface(crate::InterfaceCleanupError),
    /// Both independent native operations failed.
    #[cfg(target_os = "freebsd")]
    Both {
        /// Original descriptor close error.
        fd: io::Error,
        /// Original interface cleanup error and its remaining owner.
        interface: crate::InterfaceCleanupError,
    },
}
impl DeviceCleanupError {
    /// Original FD close error, if the native close failed.
    #[must_use]
    pub const fn fd_error(&self) -> Option<&io::Error> {
        match self {
            Self::Descriptor(error) => Some(error),
            #[cfg(target_os = "freebsd")]
            Self::Both { fd, .. } => Some(fd),
            #[cfg(target_os = "freebsd")]
            Self::Interface(_) => None,
        }
    }
    /// Original interface destruction error and its retained cleanup capability.
    #[cfg(target_os = "freebsd")]
    #[must_use]
    pub const fn interface_error(&self) -> Option<&crate::InterfaceCleanupError> {
        match self {
            Self::Interface(error)
            | Self::Both {
                interface: error, ..
            } => Some(error),
            Self::Descriptor(_) => None,
        }
    }
    /// Recover both independent errors without retrying either operation.
    #[cfg(target_os = "freebsd")]
    #[must_use]
    pub fn into_parts(self) -> (Option<io::Error>, Option<crate::InterfaceCleanupError>) {
        match self {
            Self::Descriptor(error) => (Some(error), None),
            Self::Interface(error) => (None, Some(error)),
            Self::Both { fd, interface } => (Some(fd), Some(interface)),
        }
    }
    fn primary(&self) -> &io::Error {
        match self {
            Self::Descriptor(error) => error,
            #[cfg(target_os = "freebsd")]
            Self::Both { fd, .. } => fd,
            #[cfg(target_os = "freebsd")]
            Self::Interface(error) => error.error(),
        }
    }
}
impl std::fmt::Display for DeviceCleanupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Descriptor(error) => write!(f, "native descriptor close: {error}"),
            #[cfg(target_os = "freebsd")]
            Self::Interface(error) => write!(f, "native device cleanup: {error}"),
            #[cfg(target_os = "freebsd")]
            Self::Both { fd, interface } => write!(f, "native descriptor close: {fd}; {interface}"),
        }
    }
}
impl std::error::Error for DeviceCleanupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.primary())
    }
}

/// Setup failed and an independent cleanup also failed. The original error and
/// the remaining cleanup capability are retained rather than claiming rollback.
#[derive(Debug)]
#[must_use]
pub struct DeviceSetupError {
    error: io::Error,
    cleanup: io::Error,
}
impl DeviceSetupError {
    /// Original setup error.
    #[must_use]
    pub const fn error(&self) -> &io::Error {
        &self.error
    }
    /// Independent cleanup error, including DeviceCleanupError when applicable.
    #[must_use]
    pub const fn cleanup(&self) -> &io::Error {
        &self.cleanup
    }
    /// Recover setup and cleanup errors, including any explicit cleanup owner.
    #[must_use]
    pub fn into_parts(self) -> (io::Error, io::Error) {
        (self.error, self.cleanup)
    }
}
impl std::fmt::Display for DeviceSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "device setup: {}", self.error)?;
        write!(f, "; cleanup: {}", self.cleanup)
    }
}
impl std::error::Error for DeviceSetupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

const _: () = {
    const fn error_contract<T: std::error::Error + Send + Sync + 'static>() {}
    error_contract::<IntoFdError>();
    error_contract::<DeviceCleanupError>();
    error_contract::<DeviceSetupError>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
        time::Duration,
    };

    #[test]
    fn descriptor_transfer_keeps_the_original_endpoint_live() -> io::Result<()> {
        let (left, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        // Private FD ownership model only; no native TUN qualification occurs.
        let owned = crate::OwnedTun::verified(
            DeviceHandle::from_fd(left.into()),
            crate::Info {
                name: "controlled-transfer".into(),
                index: 0,
                mode: crate::Mode::RawIp,
            },
            crate::Limits::default(),
            None,
        );
        let epoch = owned.epoch();
        let handle = owned.into_handle();
        if epoch.current() || handle.requires_interface_cleanup() {
            return Err(io::Error::other(
                "transfer left authority with the old owner",
            ));
        }
        let fd = handle
            .try_into_fd()
            .map_err(|_| io::Error::other("ordinary descriptor transfer refused"))?;
        let mut original = std::fs::File::from(fd);
        original.write_all(b"original")?;
        let mut bytes = [0; 8];
        peer.read_exact(&mut bytes)?;
        if &bytes != b"original" {
            return Err(io::Error::other(
                "transferred descriptor lost its original peer",
            ));
        }
        drop(original);
        if peer.read(&mut bytes)? != 0 {
            return Err(io::Error::other(
                "dropping the descriptor did not close its peer",
            ));
        }
        Ok(())
    }
    #[test]
    fn failed_qualification_closes_only_its_consumed_endpoint() -> io::Result<()> {
        let (left, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        let handle = DeviceHandle::from_fd(left.into());
        if crate::OwnedTun::from_handle(handle, crate::Limits::default()).is_ok()
            || peer.read(&mut [0])? != 0
        {
            return Err(io::Error::other(
                "refused qualification left its endpoint live",
            ));
        }
        Ok(())
    }
    #[test]
    fn no_runtime_failure_retires_and_closes_the_controlled_owner() -> io::Result<()> {
        let (left, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        // Only a private ownership model, not a qualified native device.
        let owned = crate::OwnedTun::verified(
            DeviceHandle::from_fd(left.into()),
            crate::Info {
                name: "controlled-owner".into(),
                index: 0,
                mode: crate::Mode::RawIp,
            },
            crate::Limits::default(),
            None,
        );
        let epoch = owned.epoch();
        if crate::AsyncTun::new(owned).is_ok() || epoch.current() || peer.read(&mut [0])? != 0 {
            return Err(io::Error::other(
                "failed registration left its source active",
            ));
        }
        Ok(())
    }
}
