//! Recovery custody after consuming the original packet descriptor.

use super::{DeviceHandle, Info, Limits, OwnedFd, OwnedTun, io};
use crate::device::{InterfaceOwner, finish_freebsd_close};

#[derive(Debug)]
pub(super) struct ParkedTun {
    pub(super) info: Info,
    pub(super) limits: Limits,
    pub(super) interface: InterfaceOwner,
}

impl ParkedTun {
    pub(super) fn with_candidate(self, fd: OwnedFd) -> PacketCandidate {
        PacketCandidate {
            handle: DeviceHandle::with_owner(fd, self.interface),
            info: self.info,
            limits: self.limits,
        }
    }

    pub(super) fn defer_cleanup(self) -> io::Result<()> {
        finish_freebsd_close(Ok(()), Err(self.interface.deferred())).map(drop)
    }
}

pub(super) struct PacketClose {
    pub(super) parked: ParkedTun,
    pub(super) result: io::Result<()>,
}

/// An opened descriptor with its cleanup responsibility, before I/O admission.
#[derive(Debug)]
pub(super) struct PacketCandidate {
    pub(super) handle: DeviceHandle,
    pub(super) info: Info,
    pub(super) limits: Limits,
}

impl PacketCandidate {
    pub(super) fn from_refused_registration(tun: OwnedTun) -> Self {
        let OwnedTun {
            epoch,
            handle,
            info,
            limits,
            ..
        } = tun;
        drop(epoch);
        Self {
            handle,
            info,
            limits,
        }
    }

    pub(super) fn defer_cleanup(mut self) -> io::Result<()> {
        self.handle.defer_interface_cleanup();
        self.handle.close()
    }

    pub(super) fn close_for_recovery(self) -> Result<PacketClose, Self> {
        let Self {
            handle,
            info,
            limits,
        } = self;
        match handle.into_managed() {
            Ok((fd, interface)) => Ok(PacketClose::new(fd, interface, info, limits)),
            Err(handle) => Err(Self {
                handle,
                info,
                limits,
            }),
        }
    }
}

impl PacketClose {
    fn new(fd: OwnedFd, interface: InterfaceOwner, info: Info, limits: Limits) -> Self {
        let result = nix::unistd::close(fd).map_err(Into::into);
        Self {
            parked: ParkedTun {
                info,
                limits,
                interface,
            },
            result,
        }
    }
}

impl OwnedTun {
    pub(super) fn close_for_recovery(self) -> Result<PacketClose, Self> {
        let Self {
            epoch,
            handle,
            info,
            limits,
            next_effect,
        } = self;
        let (fd, interface) = match handle.into_managed() {
            Ok(managed) => managed,
            Err(handle) => {
                return Err(Self {
                    epoch,
                    handle,
                    info,
                    limits,
                    next_effect,
                });
            }
        };
        drop(epoch);
        Ok(PacketClose::new(fd, interface, info, limits))
    }
}
