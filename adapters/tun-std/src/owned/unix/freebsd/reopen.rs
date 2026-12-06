//! One-shot closure of a manual TUN FD followed by recoverable native open.
use super::{
    AsyncTun, Epoch, FreeBsdRecovery, Info, OwnedTun, PacketCandidate, PacketClose, ParkedTun,
    platform, recreate::RecreateSource, register,
};
use std::{fmt, io};
use tokio::time::Instant;

#[derive(Debug)]
enum ReopenPacket {
    Parked(ParkedTun),
    Candidate(PacketCandidate),
}

/// A checkpointed manual TUN after confirmed retirement of its original FD.
/// The owner retains the same interface and any FD already opened for it.
#[derive(Debug)]
#[must_use]
pub struct FreeBsdReopen {
    packet: ReopenPacket,
    original: Epoch,
    until: Instant,
}

/// Refusal to begin physical recovery of the original persistent interface.
#[derive(Debug)]
pub enum FreeBsdReopenStartError {
    /// The original descriptor and checkpoint verify a transient interface.
    /// Its FD remains live so the owner can register another packet epoch.
    Transient(Box<FreeBsdRecovery>),
    /// The original FD remains live. No close was attempted.
    BeforeClose {
        /// Original retained packet descriptor and interface checkpoint.
        owner: Box<FreeBsdRecovery>,
        /// Actual qualification or deadline failure.
        error: io::Error,
    },
    /// The close failed and consumed the original local FD owner.
    CloseUnconfirmed(Box<FreeBsdUnconfirmedClose>),
}

/// An uncertain original FD close with its exact errno and interface custody.
/// This owner cannot mint a replacement FD. Dropping leaves the active
/// checkpoint available for later independently qualified cleanup.
#[derive(Debug)]
#[must_use]
pub struct FreeBsdUnconfirmedClose {
    parked: ParkedTun,
    original: Epoch,
    error: io::Error,
}

impl FreeBsdUnconfirmedClose {
    pub(super) fn new(parked: ParkedTun, original: Epoch, error: io::Error) -> Self {
        Self {
            parked,
            original,
            error,
        }
    }
    /// Permanently retired original packet epoch.
    #[must_use]
    pub const fn original_epoch(&self) -> &Epoch {
        &self.original
    }

    /// Actual original close failure.
    #[must_use]
    pub const fn error(&self) -> &io::Error {
        &self.error
    }

    /// Return the original failure and the separately retained cleanup result.
    /// No further FD close or administrative ioctl is attempted. The cleanup
    /// error holds the original interface and active checkpoint.
    pub fn defer_cleanup(self) -> (io::Error, io::Result<()>) {
        (self.error, self.parked.defer_cleanup())
    }
}

impl fmt::Display for FreeBsdReopenStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient(_) => f.write_str("FreeBSD TUN is an owned transient interface"),
            Self::BeforeClose { error, .. } => write!(f, "FreeBSD TUN reopen preflight: {error}"),
            Self::CloseUnconfirmed(owner) => {
                write!(
                    f,
                    "FreeBSD TUN original close unconfirmed: {}",
                    owner.error()
                )
            }
        }
    }
}
impl std::error::Error for FreeBsdReopenStartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transient(_) => None,
            Self::BeforeClose { error, .. } => Some(error),
            Self::CloseUnconfirmed(owner) => Some(owner.error()),
        }
    }
}

/// The boundary that refused a physically reopened packet candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeBsdReopenStage {
    /// The original absolute recovery deadline has passed.
    Deadline,
    /// Resolve and open the exact original persistent device.
    Open,
    /// Verify the opened descriptor, active checkpoint, framing and original FIB.
    Qualify,
    /// Register the qualified descriptor on the caller's reactor.
    Register,
}

/// The unchanged physical recovery owner and actual refusal.
#[derive(Debug)]
pub struct FreeBsdReopenError {
    owner: Box<FreeBsdReopen>,
    stage: FreeBsdReopenStage,
    error: io::Error,
}

impl FreeBsdReopenError {
    /// Resume the same operation or retain its exact interface cleanup owner.
    pub fn into_parts(self) -> (FreeBsdReopen, FreeBsdReopenStage, io::Error) {
        (*self.owner, self.stage, self.error)
    }
}
impl fmt::Display for FreeBsdReopenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FreeBSD TUN physical reopen {:?}: {}",
            self.stage, self.error
        )
    }
}
impl std::error::Error for FreeBsdReopenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The exact original manual interface under a new native packet descriptor.
/// Link, address, route and packet admission decisions still belong to the
/// recovery controller. Closing the old FD can have changed that configuration.
#[must_use]
pub struct FreeBsdReopened {
    source: AsyncTun,
    original: Epoch,
    until: Instant,
}

impl fmt::Debug for FreeBsdReopened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FreeBsdReopened")
            .field("original", &self.original)
            .field("current", &self.source.epoch())
            .field("until", &self.until)
            .finish()
    }
}

impl FreeBsdReopened {
    /// Transfer the candidate FD, retired epoch and unchanged deadline for
    /// configuration observation and controlled packet admission.
    #[must_use]
    pub fn into_parts(self) -> (AsyncTun, Epoch, Instant) {
        (self.source, self.original, self.until)
    }
}

impl FreeBsdRecovery {
    /// Validate the managed manual interface, then close its old FD exactly once.
    /// The caller must retire original route operations and serialize native
    /// interface/device administration throughout this recovery.
    ///
    /// # Errors
    /// Verified transient lifetime and preflight refusal retain the open FD.
    /// An unconfirmed close retains the original checkpoint with no authority
    /// to open a new FD.
    pub fn begin_reopen(
        mut self,
        until: Instant,
    ) -> Result<FreeBsdReopen, FreeBsdReopenStartError> {
        let prepared = (|| {
            check_deadline(until)?;
            let scope = platform::recovery::prepare_reopen_packet(
                &mut self.tun.handle,
                &self.tun.info,
                self.original.route_table(),
            )?;
            check_deadline(until)?;
            Ok(scope)
        })();
        match prepared {
            Err(error) => return Err(self.before_close(error)),
            Ok(platform::recovery::ReopenScope::Transient) => {
                return Err(FreeBsdReopenStartError::Transient(Box::new(self)));
            }
            Ok(platform::recovery::ReopenScope::Manual) => {}
        }
        let Self { tun, original } = self;
        match tun.close_for_recovery() {
            Ok(PacketClose {
                parked,
                result: Ok(()),
            }) => Ok(FreeBsdReopen {
                packet: ReopenPacket::Parked(parked),
                original,
                until,
            }),
            Ok(PacketClose {
                parked,
                result: Err(error),
            }) => Err(FreeBsdReopenStartError::CloseUnconfirmed(Box::new(
                FreeBsdUnconfirmedClose::new(parked, original, error),
            ))),
            Err(tun) => {
                Err(Self { tun, original }.before_close(io::ErrorKind::NotConnected.into()))
            }
        }
    }

    fn before_close(self, error: io::Error) -> FreeBsdReopenStartError {
        FreeBsdReopenStartError::BeforeClose {
            owner: Box::new(self),
            error,
        }
    }
}

impl FreeBsdReopen {
    /// Begin absence verification after a confirmed descriptor close.
    /// The caller provides every original owned route key and serializes native
    /// route and interface administration through recreation.
    pub fn begin_recreate(
        self,
        keys: Vec<super::FreeBsdRouteKey>,
    ) -> Result<super::FreeBsdRecreate, super::FreeBsdRecreateStartError<Self>> {
        let until = self.until;
        super::recreate::begin(self, keys, until)
    }

    /// Open and register the original unit. An already opened candidate FD is
    /// requalified and reused if a previous attempt failed after open.
    ///
    /// # Errors
    /// Retains the original interface, checkpoint and any opened FD. Native
    /// operations cannot be preempted. Check the returned deadline again before
    /// exposing packet readiness.
    pub fn open(self) -> Result<FreeBsdReopened, FreeBsdReopenError> {
        if let Err(error) = check_deadline(self.until) {
            return Err(self.refused(FreeBsdReopenStage::Deadline, error));
        }
        let Self {
            packet,
            original,
            until,
        } = self;
        let fib = original.route_table();
        let mut candidate = match packet {
            ReopenPacket::Candidate(candidate) => candidate,
            ReopenPacket::Parked(mut parked) => {
                match platform::recovery::open_retained_packet(
                    &mut parked.interface.lease,
                    &parked.info,
                    fib,
                ) {
                    Ok(fd) => parked.with_candidate(fd),
                    Err(error) => {
                        return Err(Self {
                            packet: ReopenPacket::Parked(parked),
                            original,
                            until,
                        }
                        .refused(FreeBsdReopenStage::Open, error));
                    }
                }
            }
        };
        let qualified = (|| {
            check_deadline(until).map_err(|error| (FreeBsdReopenStage::Deadline, error))?;
            platform::recovery::verify_retained_packet(&mut candidate.handle, &candidate.info, fib)
                .map_err(|error| (FreeBsdReopenStage::Qualify, error))?;
            check_deadline(until).map_err(|error| (FreeBsdReopenStage::Deadline, error))
        })();
        if let Err((stage, error)) = qualified {
            return Err(Self {
                packet: ReopenPacket::Candidate(candidate),
                original,
                until,
            }
            .refused(stage, error));
        }
        let tun = OwnedTun::verified(candidate.handle, candidate.info, candidate.limits, fib);
        match register(tun) {
            Ok(source) => Ok(FreeBsdReopened {
                source,
                original,
                until,
            }),
            Err(failure) => {
                let (tun, error) = failure.into_parts();
                Err(Self {
                    packet: ReopenPacket::Candidate(PacketCandidate::from_refused_registration(
                        tun,
                    )),
                    original,
                    until,
                }
                .refused(FreeBsdReopenStage::Register, error))
            }
        }
    }

    /// Close the candidate FD if present, deferring administrative interface
    /// destruction with the original checkpoint still attached to its owner.
    ///
    /// # Errors
    /// Returns the retained interface cleanup owner and any actual FD error.
    pub fn defer_cleanup(self) -> io::Result<()> {
        match self.packet {
            ReopenPacket::Parked(parked) => parked.defer_cleanup(),
            ReopenPacket::Candidate(candidate) => candidate.defer_cleanup(),
        }
    }

    fn refused(self, stage: FreeBsdReopenStage, error: io::Error) -> FreeBsdReopenError {
        FreeBsdReopenError {
            owner: Box::new(self),
            stage,
            error,
        }
    }
}

impl RecreateSource for FreeBsdReopen {
    fn parts(&mut self) -> (&Info, Option<&mut platform::InterfaceLease>, &Epoch) {
        let (info, lease) = match &mut self.packet {
            ReopenPacket::Parked(parked) => (&parked.info, Some(&mut parked.interface.lease)),
            ReopenPacket::Candidate(candidate) => {
                (&candidate.info, candidate.handle.interface_mut())
            }
        };
        (info, lease, &self.original)
    }

    fn close_packet(self) -> Result<(PacketClose, Epoch), Self> {
        let Self {
            packet,
            original,
            until,
        } = self;
        match packet {
            ReopenPacket::Parked(parked) => Ok((
                PacketClose {
                    parked,
                    result: Ok(()),
                },
                original,
            )),
            ReopenPacket::Candidate(candidate) => match candidate.close_for_recovery() {
                Ok(close) => Ok((close, original)),
                Err(candidate) => Err(Self {
                    packet: ReopenPacket::Candidate(candidate),
                    original,
                    until,
                }),
            },
        }
    }
}

fn check_deadline(until: Instant) -> io::Result<()> {
    if Instant::now() >= until {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceCleanupError, DeviceHandle, Limits, Mode,
        recovery::{Journal, Record, State, test_fixture::PrivateCheckpoint},
    };
    use gnunet_native::filesystem::FileIdentity;
    use std::{
        io::{Read, Write},
        os::fd::{AsRawFd, OwnedFd},
        os::unix::net::UnixStream,
        time::Duration,
    };

    fn owner(handle: DeviceHandle) -> FreeBsdRecovery {
        OwnedTun::verified(
            handle,
            Info {
                name: String::from("tun42"),
                index: 42,
                mode: Mode::FreeBsd,
            },
            Limits::default(),
            Some(0),
        )
        .retain_freebsd()
    }

    #[test]
    fn refused_preflight_keeps_the_original_fd() -> io::Result<()> {
        let fd = OwnedFd::from(std::fs::File::open("/dev/null")?);
        let owner = owner(DeviceHandle::from_fd(fd));
        let original_fd = owner.tun.descriptor().as_raw_fd();
        let original_epoch = owner.original_epoch().clone();
        let until = Instant::now() + Duration::from_secs(5);
        let Err(FreeBsdReopenStartError::BeforeClose { owner, .. }) = owner.begin_reopen(until)
        else {
            return Err(io::Error::other(
                "unmanaged descriptor passed reopen preflight",
            ));
        };
        if owner.original_epoch() != &original_epoch
            || original_epoch.current()
            || owner.tun.descriptor().as_raw_fd() != original_fd
        {
            return Err(io::Error::other(
                "preflight lost the original descriptor or epoch",
            ));
        }
        owner.close()
    }

    #[test]
    fn physical_retry_preserves_an_existing_candidate_fd() -> io::Result<()> {
        let (fd, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        let FreeBsdRecovery { tun, original } = owner(DeviceHandle::from_fd(fd.into()));
        let until = Instant::now() + Duration::from_secs(5);
        // Model a previously opened candidate without a managed interface.
        // Qualification must fail before any attempt to close or reopen it.
        let reopen = FreeBsdReopen {
            packet: ReopenPacket::Candidate(PacketCandidate::from_refused_registration(tun)),
            original,
            until,
        };
        let failure = reopen
            .open()
            .err()
            .ok_or_else(|| io::Error::other("unqualified candidate was accepted"))?;
        let (reopen, stage, _) = failure.into_parts();
        let ReopenPacket::Candidate(candidate) = &reopen.packet else {
            return Err(io::Error::other(
                "qualification dropped the opened candidate",
            ));
        };
        if stage != FreeBsdReopenStage::Qualify
            || reopen.until != until
            || reopen.original.current()
        {
            return Err(io::Error::other(
                "qualification changed the original epoch or deadline",
            ));
        }
        std::fs::File::from(candidate.handle.fd().try_clone()?).write_all(b"a")?;
        let mut byte = [0];
        peer.read_exact(&mut byte)?;
        if byte != *b"a" {
            return Err(io::Error::other(
                "original candidate did not reach its peer",
            ));
        }
        reopen.defer_cleanup()?;
        if peer.read(&mut byte)? != 0 {
            return Err(io::Error::other("candidate was not closed during cleanup"));
        }
        Ok(())
    }

    #[test]
    fn confirmed_packet_close_keeps_the_original_checkpoint_locked() -> io::Result<()> {
        let private = PrivateCheckpoint::new()?;
        let path = private.path();
        let mut journal = Journal::open(&path)?;
        let intent = journal.begin(Some("tun42"))?;
        let mut name = [0; 16];
        name[..5].copy_from_slice(b"tun42");
        let record = Record {
            name,
            device: name,
            index: 42,
            birth: intent.nonce,
            file: FileIdentity::unix(1, 2),
        };
        journal.activate(record.clone())?;
        let (packet, mut peer) = UnixStream::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        // Exercise the ownership transition after successful native preflight
        // with private descriptors and checkpoint; no native TUN is opened.
        let control = std::fs::File::open("/dev/null")?.into();
        let lease =
            platform::InterfaceLease::with_test_checkpoint(control, record.clone(), journal);
        let FreeBsdRecovery { tun, original } =
            owner(DeviceHandle::with_interface(packet.into(), lease));
        let PacketClose { parked, result } = tun
            .close_for_recovery()
            .map_err(|_| io::Error::other("managed packet close was refused"))?;
        result?;
        if peer.read(&mut [0])? != 0 || original.current() {
            return Err(io::Error::other(
                "packet close left the original source active",
            ));
        }
        let Err(cleanup) = parked.defer_cleanup() else {
            return Err(io::Error::other(
                "defer claimed successful interface retirement",
            ));
        };
        let (descriptor_error, Some(mut retained)) =
            cleanup.downcast::<DeviceCleanupError>()?.into_parts()
        else {
            return Err(io::Error::other("defer lost the original cleanup owner"));
        };
        if descriptor_error.is_some()
            || retained.recovery_record() != Some(&record)
            || retained.reconcile_checkpoint()? != &State::Active(record.clone())
            || !Journal::open(&path).is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            return Err(io::Error::other(
                "cleanup did not retain the original locked checkpoint",
            ));
        }
        drop(retained);
        if Journal::open(&path)?.state() != Some(&State::Active(record)) {
            return Err(io::Error::other(
                "dropping the owner changed the active checkpoint",
            ));
        }
        Ok(())
    }
}
