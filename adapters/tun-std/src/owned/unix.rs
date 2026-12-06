//! Unix native descriptor qualification and physical interface ownership.
#[cfg(target_os = "freebsd")]
use crate::recovery;
use crate::{DeviceHandle, Epoch, Info, Limits, Stamp, platform, routes};
#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(target_os = "freebsd")]
pub use freebsd::{
    FreeBsdRecovery, FreeBsdRecreate, FreeBsdRecreateStartError, FreeBsdRecreated, FreeBsdReopen,
    FreeBsdReopenError, FreeBsdReopenStage, FreeBsdReopenStartError, FreeBsdReopened,
    FreeBsdRestartError, FreeBsdRestartStage, FreeBsdRouteKey, FreeBsdUnconfirmedClose,
    FreeBsdVacancy,
};
use std::{
    cell::Cell,
    io,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    rc::Rc,
};
/// One exclusively owned verified TUN FD. Drop closes it and retires its epoch.
/// Existing duplicated descriptors remain the caller's responsibility.
/// Persistent FreeBSD interfaces require explicit close for destruction.
#[derive(Debug)]
pub struct OwnedTun {
    epoch: EpochOwner,
    pub(crate) handle: DeviceHandle,
    pub(crate) info: Info,
    pub(crate) limits: Limits,
    pub(crate) next_effect: u64,
}

#[derive(Debug)]
struct EpochOwner(Epoch);

impl EpochOwner {
    fn new(route_table: Option<u32>) -> Self {
        Self(Epoch(Rc::new(Stamp {
            alive: Cell::new(true),
            route_table,
        })))
    }

    fn retire(&self) {
        self.0.0.alive.set(false);
    }
}

impl Drop for EpochOwner {
    fn drop(&mut self) {
        self.retire();
    }
}

impl OwnedTun {
    pub(crate) fn verified(
        handle: DeviceHandle,
        info: Info,
        limits: Limits,
        route_table: Option<u32>,
    ) -> Self {
        Self {
            epoch: EpochOwner::new(route_table),
            handle,
            info,
            limits,
            next_effect: 0,
        }
    }

    /// Verify a transferred device handle while retaining its interface cleanup
    /// responsibility. Refusal closes it and preserves any independent cleanup
    /// error in DeviceSetupError. No externally supplied metadata is trusted.
    ///
    /// # Errors
    /// Returns the validation or native qualification error. When cleanup also
    /// fails, [DeviceSetupError](crate::DeviceSetupError) retains both failures and the remaining owner.
    pub fn from_handle(handle: DeviceHandle, limits: Limits) -> io::Result<Self> {
        let prepared = (|| {
            limits.validate()?;
            let fd = handle.fd();
            let info = platform::verify(fd)?;
            platform::nonblocking(fd)?;
            let table = routes::table(&info)?;
            Ok((info, table))
        })();
        let (info, route_table) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Err(handle.setup_error(error)),
        };
        Ok(Self::verified(handle, info, limits, route_table))
    }
    /// Consume and validate an existing real native TUN descriptor. This adopts
    /// packet ownership, never another owner's persistent interface cleanup.
    ///
    /// # Errors
    /// Returns invalid limits, unsupported device/framing, or the original native
    /// verification error. The consumed descriptor is closed on refusal.
    pub fn from_fd(fd: OwnedFd, limits: Limits) -> io::Result<Self> {
        Self::from_handle(DeviceHandle::from_fd(fd), limits)
    }
    pub(crate) fn native_fd(&self) -> &OwnedFd {
        self.handle.fd()
    }
    pub(crate) fn defer_interface_cleanup(&mut self) {
        self.handle.defer_interface_cleanup();
    }
    pub(crate) fn setup_error(self, error: io::Error) -> io::Error {
        self.into_handle().setup_error(error)
    }
    /// Linux: open /dev/net/tun and issue the actual TUNSETIFF, without configuring
    /// addresses/routes. Name None requests kernel allocation; errors retain errno.
    #[cfg(target_os = "linux")]
    pub fn open_linux(
        name: Option<&str>,
        packet_information: bool,
        limits: Limits,
    ) -> io::Result<Self> {
        limits.validate()?;
        let fd = platform::open(name, packet_information)?;
        Self::from_fd(fd, limits)
    }
    /// Linux: create a nonpersistent TUN using TUNSETIFF with IFF_TUN_EXCL.
    /// A requested existing name is refused by the kernel; no name lookup or
    /// nonexclusive fallback can adopt another owner's interface. None requests
    /// a fresh kernel-selected name. Actual ioctl/open errno is preserved.
    #[cfg(target_os = "linux")]
    pub fn open_linux_exclusive(
        name: Option<&str>,
        packet_information: bool,
        limits: Limits,
    ) -> io::Result<Self> {
        limits.validate()?;
        let fd = platform::open_exclusive(name, packet_information)?;
        Self::from_fd(fd, limits)
    }
    /// Permit asymmetric IPv4 input on this Linux TUN. If effective reverse-path
    /// filtering is strict, set loose checking on the original interface only.
    /// The setting lasts for that interface's lifetime; use an exclusively
    /// created nonpersistent TUN when the caller should own that lifetime.
    ///
    /// # Errors
    /// Preserves namespace, interface qualification and procfs errors. An
    /// error after a write can leave the original interface's setting changed.
    #[cfg(target_os = "linux")]
    pub fn allow_linux_asymmetric_ipv4(&mut self) -> io::Result<()> {
        platform::allow_asymmetric_ipv4(self.native_fd(), &self.info)
    }
    /// macOS: connect the real utun kernel control; None requests a free unit,
    /// Some(n) requests utunN. It does not install an address or route.
    #[cfg(target_os = "macos")]
    pub fn open_utun(unit: Option<u32>, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let fd = platform::open(unit)?;
        Self::from_fd(fd, limits)
    }
    /// FreeBSD: exclusively create a new TUN, optionally with an exact name.
    /// An existing requested unit/name is refused. Other names use a fresh clone
    /// followed by native rename. No addresses or routes are configured here.
    /// Interface administration/device access must be serialized by the caller.
    ///
    /// # Errors
    /// Returns invalid limits/names or native creation, open, rename, FIB or
    /// framing errors. [DeviceSetupError](crate::DeviceSetupError) retains independent cleanup failure.
    #[cfg(target_os = "freebsd")]
    pub fn open_freebsd_exclusive(name: Option<&str>, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        Self::from_handle(platform::open_exclusive(name)?, limits)
    }
    /// FreeBSD: provision a manual-lifetime TUN with a private recovery checkpoint.
    /// Packet descriptor closure leaves the interface owned by the checkpoint.
    /// Saved native ownership is retired before another allocation. Outstanding
    /// allocation intents fence recreation. The checkpoint parent must already
    /// be private and device/interface administration must be serialized.
    ///
    /// # Errors
    /// Retains startup stage, original errors and checkpoint/cleanup ownership.
    #[cfg(target_os = "freebsd")]
    pub fn open_freebsd_recoverable(
        name: Option<&str>,
        checkpoint: &std::path::Path,
        limits: Limits,
    ) -> Result<Self, recovery::OpenError> {
        recovery::managed::open(name, checkpoint, limits)
    }
    /// Open an existing FreeBSD TUN. Observe the listed character node before
    /// lookup, and check the opened descriptor and interface name/index before
    /// enabling its native family header. The caller serializes interface
    /// administration and device access across the open.
    /// Close retires packet ownership and lets the kernel clear link/address
    /// state, but does not destroy the persistent FreeBSD interface. Interface
    /// creation/destruction remains with the caller's administrative owner.
    #[cfg(target_os = "freebsd")]
    pub fn open_freebsd_existing(name: &str, limits: Limits) -> io::Result<Self> {
        limits.validate()?;
        let fd = platform::open_existing(name)?;
        Self::from_fd(fd, limits)
    }
    /// Immutable actual device metadata.
    #[must_use]
    pub const fn info(&self) -> &Info {
        &self.info
    }
    /// Original persistent FreeBSD selector. Encoding is not a durable
    /// checkpoint and does not grant cleanup authority.
    #[cfg(target_os = "freebsd")]
    #[must_use]
    pub fn recovery_record(&self) -> Option<&recovery::Record> {
        self.handle.recovery_record()
    }
    /// Original physical lifetime token.
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.epoch_ref().clone()
    }
    pub(crate) fn epoch_ref(&self) -> &Epoch {
        &self.epoch.0
    }
    /// Close packet ownership and any owned interface lifetime. Independent
    /// failures remain in DeviceCleanupError; descriptor closes are never retried.
    ///
    /// # Errors
    /// Returns [DeviceCleanupError](crate::DeviceCleanupError) inside [`io::Error`] when native close or
    /// interface cleanup fails, or interface cleanup was explicitly deferred.
    pub fn close(self) -> io::Result<()> {
        self.into_handle().close()
    }
    /// Borrow the actual FD. Independent duplicates must close before a manually
    /// managed FreeBSD interface owner: native destruction can wait for open users.
    #[must_use]
    pub fn descriptor(&self) -> BorrowedFd<'_> {
        self.handle.as_fd()
    }
    /// Transfer the entire raw device owner, retiring old epoch/effect authority.
    /// The interface cleanup responsibility moves with its original descriptor.
    pub fn into_handle(self) -> DeviceHandle {
        let Self { epoch, handle, .. } = self;
        drop(epoch);
        handle
    }
}
impl AsRawFd for OwnedTun {
    fn as_raw_fd(&self) -> RawFd {
        self.handle.as_raw_fd()
    }
}
