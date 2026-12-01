//! Bounded replay operations and the original PEERSTORE callbacks that retire them.

use super::{Effect, Kind, Phase, ResultKind, Role, Session, Ticket, Time, wire};
use crate::storage::Slots;
use gnunet_crypto::Entropy;
use gnunet_types::Error;

/// This local limit covers two initial operations and thirty overlapping rekeys.
pub const REPLAY_CAPACITY: usize = u32::BITS as usize;

/// A replay value uses a distinct official PEERSTORE key.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReplayKind {
    /// Initial purpose31 timestamp.
    Handshake,
    /// Challenge-ACK purpose39 timestamp.
    Acknowledgement,
    /// Purpose32 rekey timestamp.
    Rekey,
}

impl ReplayKind {
    const fn index(self) -> usize {
        match self {
            Self::Handshake => 0,
            Self::Acknowledgement => 1,
            Self::Rekey => 2,
        }
    }

    /// Exact source PEERSTORE key string, without an added protocol namespace.
    #[must_use]
    pub const fn key(self) -> &'static [u8] {
        match self {
            Self::Handshake => b"transport-tcp-communicator-handshake",
            Self::Acknowledgement => b"transport-tcp-communicator-handshake-ack",
            Self::Rekey => b"transport-tcp-communicator-rekey",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Slot(u8);

impl Slot {
    const HANDSHAKE: Self = Self(0);
    const ACK: Self = Self(1);
    const INITIAL: u32 = Self::HANDSHAKE.bit() | Self::ACK.bit();

    const fn bit(self) -> u32 {
        1 << self.0
    }

    const fn index(self) -> usize {
        self.0 as usize
    }

    const fn kind(self) -> ReplayKind {
        match self {
            Self::HANDSHAKE => ReplayKind::Handshake,
            Self::ACK => ReplayKind::Acknowledgement,
            _ => ReplayKind::Rekey,
        }
    }

    fn first(bits: u32) -> Option<Self> {
        (bits != 0).then(|| Self(bits.trailing_zeros() as u8))
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Remote {
    Query,
    Store,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Operation {
    Start(Slot),
    Store(Slot),
    Next(Slot),
    Cancel(Slot, Remote),
}

impl Operation {
    pub(super) const fn slot(self) -> Slot {
        match self {
            Self::Start(slot) | Self::Store(slot) | Self::Next(slot) | Self::Cancel(slot, _) => {
                slot
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scan {
    Waiting,
    Next,
    Cancel,
}

#[derive(Clone, Copy, Debug)]
enum Entry {
    Free,
    Start { serial: u64, received: u64 },
    Query { serial: u64, scan: Scan },
    StoreReady,
    Store { serial: u64, cancel: bool },
}

enum Work {
    Start(u64),
    Store,
    Next,
    Cancel(Remote, u64),
}

impl Entry {
    const fn ready(self) -> Option<Work> {
        match self {
            Self::Start { serial, .. } => Some(Work::Start(serial)),
            Self::Query {
                scan: Scan::Next, ..
            } => Some(Work::Next),
            Self::Query {
                serial,
                scan: Scan::Cancel,
            } => Some(Work::Cancel(Remote::Query, serial)),
            Self::StoreReady => Some(Work::Store),
            Self::Store {
                serial,
                cancel: true,
            } => Some(Work::Cancel(Remote::Store, serial)),
            _ => None,
        }
    }

    const fn remote(self) -> Option<(Remote, u64)> {
        match self {
            Self::Query { serial, .. } => Some((Remote::Query, serial)),
            Self::Store { serial, .. } => Some((Remote::Store, serial)),
            _ => None,
        }
    }
}

/// Exclusive caller backing for one replay operation.
#[derive(Debug)]
pub struct ReplaySlot(Entry);

impl ReplaySlot {
    /// Create an empty slot, including in a static array without allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self(Entry::Free)
    }
}

impl Default for ReplaySlot {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) type Backing<'a> = Slots<'a, ReplaySlot>;

pub(super) struct Replays<'a> {
    backing: Backing<'a>,
    latest: [u64; 3],
    limit: u8,
    ready: u32,
    remote: u32,
    cursor: u8,
}

impl<'a> Replays<'a> {
    pub(super) fn new(backing: Backing<'a>, limit: usize) -> Self {
        debug_assert!(limit <= backing.limit() && (3..=REPLAY_CAPACITY).contains(&limit));
        Self {
            backing,
            latest: [0; 3],
            limit: limit as u8,
            ready: 0,
            remote: 0,
            cursor: 0,
        }
    }

    pub(super) fn take_backing(&mut self) -> Backing<'a> {
        debug_assert!(!self.has_pending());
        core::mem::replace(&mut self.backing, Backing::borrowed(&mut []))
    }

    pub(super) const fn has_pending(&self) -> bool {
        self.occupied() != 0
    }

    pub(super) fn handshake_query(&self) -> bool {
        matches!(self.entry(Slot::HANDSHAKE), Some(Entry::Query { .. }))
    }

    pub(super) const fn ack_pending(&self) -> bool {
        self.occupied() & Slot::ACK.bit() != 0
    }

    const fn occupied(&self) -> u32 {
        self.ready | self.remote
    }

    fn entry(&self, slot: Slot) -> Option<Entry> {
        (self.occupied() & slot.bit() != 0).then(|| self.backing[slot.index()].0)
    }

    fn index(&mut self, slot: Slot, entry: Entry) {
        fn set(mask: &mut u32, bit: u32, present: bool) {
            *mask = (*mask & !bit) | (u32::from(present) * bit);
        }

        let bit = slot.bit();
        set(&mut self.ready, bit, entry.ready().is_some());
        set(&mut self.remote, bit, entry.remote().is_some());
    }

    fn replace(&mut self, slot: Slot, entry: Entry) {
        self.backing[slot.index()] = ReplaySlot(entry);
        self.index(slot, entry);
    }

    fn available(&self, kind: ReplayKind) -> Result<Slot, Error> {
        let fixed = match kind {
            ReplayKind::Handshake => Slot::HANDSHAKE,
            ReplayKind::Acknowledgement => Slot::ACK,
            ReplayKind::Rekey => {
                let allowed = u32::MAX >> (u32::BITS - u32::from(self.limit));
                return Slot::first(allowed & !(self.occupied() | Slot::INITIAL))
                    .ok_or(Error::Capacity);
            }
        };
        if self.occupied() & fixed.bit() != 0 {
            return Err(Error::WouldBlock);
        }
        Ok(fixed)
    }

    fn start(&mut self, slot: Slot, serial: u64, received: u64) -> Result<(), Error> {
        let entry = Entry::Start { serial, received };
        // Allocation must finish before publishing the slot or advancing its floor.
        self.backing
            .initialize(slot.index(), usize::from(self.limit), ReplaySlot(entry))?;
        self.index(slot, entry);
        self.latest[slot.kind().index()] = received;
        Ok(())
    }

    fn next_ready(&self) -> Option<(Slot, Work)> {
        let slot = Slot::first(self.ready & (u32::MAX << self.cursor))
            .or_else(|| Slot::first(self.ready))?;
        Some((slot, self.entry(slot)?.ready()?))
    }

    fn selected(&mut self, slot: Slot) {
        self.cursor = ((slot.index() + 1) % REPLAY_CAPACITY) as u8;
    }

    pub(super) fn next_cancel(&self) -> Option<(Operation, u64)> {
        let slot = Slot::first(self.remote)?;
        let (remote, serial) = self.entry(slot)?.remote()?;
        Some((Operation::Cancel(slot, remote), serial))
    }

    pub(super) fn close(&mut self, leased: Option<Operation>) {
        // Only remote owners and the original leased, possibly submitted effect
        // can still require a result. Their rows and serials stay unchanged.
        self.ready &= self.remote | leased.map_or(0, |op| op.slot().bit());
    }

    pub(super) fn discard(&mut self, operation: Operation) {
        self.replace(operation.slot(), Entry::Free);
    }
}

impl<'a> Session<'a> {
    pub(super) fn replay_start(&mut self, kind: ReplayKind, received: u64) -> Result<(), Error> {
        if received < self.replay.latest[kind.index()] {
            self.destroy();
            return Err(Error::Replay);
        }
        let serial = self.next_serial()?;
        let result = self
            .replay
            .available(kind)
            .and_then(|slot| self.replay.start(slot, serial, received));
        if let Err(error) = result {
            if error != Error::WouldBlock {
                self.diagnostics.admission_failures =
                    self.diagnostics.admission_failures.saturating_add(1);
                self.destroy();
            }
            return Err(error);
        }
        self.serial = serial;
        Ok(())
    }

    pub(super) fn lease_replay(&mut self) -> Result<Option<Ticket<'a>>, Error> {
        let Some((slot, work)) = self.replay.next_ready() else {
            return Ok(None);
        };
        let ticket = match work {
            Work::Start(serial) => self.control(Kind::Replay(Operation::Start(slot)), serial),
            Work::Next => self.mint(Kind::Replay(Operation::Next(slot)))?,
            Work::Store => self.mint(Kind::Replay(Operation::Store(slot)))?,
            Work::Cancel(remote, serial) => {
                self.control(Kind::Replay(Operation::Cancel(slot, remote)), serial)
            }
        };
        self.replay.selected(slot);
        Ok(Some(ticket))
    }

    pub(super) fn replay_effect(
        &self,
        op: Operation,
        serial: u64,
    ) -> Result<Effect<'_, 'a>, Error> {
        let slot = op.slot();
        let kind = slot.kind();
        Ok(match op {
            Operation::Start(_) => {
                let Some(Entry::Start { received, .. }) = self.replay.entry(slot) else {
                    return Err(Error::Stale);
                };
                Effect::ReplayStart {
                    kind,
                    peer: self.target.ok_or(Error::NotReady)?,
                    received,
                }
            }
            Operation::Store(_) => Effect::ReplayStore {
                kind,
                peer: self.target.ok_or(Error::NotReady)?,
                value: self.replay.latest[kind.index()].to_be_bytes(),
            },
            Operation::Next(_) => {
                let Some(Entry::Query { serial, .. }) = self.replay.entry(slot) else {
                    return Err(Error::Stale);
                };
                Effect::ReplayNext(
                    kind,
                    self.control(Kind::Replay(Operation::Start(slot)), serial),
                )
            }
            Operation::Cancel(_, remote) => {
                let (store, original) = match remote {
                    Remote::Query => (false, Operation::Start(slot)),
                    Remote::Store => (true, Operation::Store(slot)),
                };
                Effect::ReplayCancel(kind, store, self.control(Kind::Replay(original), serial))
            }
        })
    }

    pub(super) fn acknowledge_replay(
        &mut self,
        op: Operation,
        serial: u64,
        result: ResultKind,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        let slot = op.slot();
        let closing = matches!(self.phase, Phase::Finishing | Phase::Closing);
        let success = result == ResultKind::Success;
        let scan = if closing { Scan::Cancel } else { Scan::Waiting };
        match (op, self.replay.entry(slot)) {
            (
                Operation::Start(_),
                Some(Entry::Start {
                    serial: original, ..
                }),
            ) if original == serial => {
                if success {
                    self.replay.replace(slot, Entry::Query { serial, scan });
                    if !closing {
                        match slot.kind() {
                            ReplayKind::Handshake => self.progress(time, entropy)?,
                            ReplayKind::Acknowledgement => {
                                if self.role == Role::Inbound {
                                    self.send_ack(time)?;
                                }
                                self.initial_verified = true;
                                self.queue_add = true;
                                self.phase = Phase::Registering;
                            }
                            ReplayKind::Rekey => {
                                let prk = self.pending_rekey.take().ok_or(Error::NotReady)?;
                                self.incoming.as_mut().ok_or(Error::NotReady)?.rekey(&prk)?;
                                self.metrics.rekey_applied();
                                self.unverified_size =
                                    self.unverified_size.saturating_add(wire::REKEY);
                                self.pending = super::Pending::None;
                            }
                        }
                    }
                } else {
                    self.replay.replace(slot, Entry::Free);
                    if !closing {
                        self.finish(time)?;
                    }
                }
            }
            (Operation::Store(_), Some(Entry::StoreReady)) => {
                if success {
                    self.replay.replace(
                        slot,
                        Entry::Store {
                            serial,
                            cancel: closing,
                        },
                    );
                } else {
                    self.replay.replace(slot, Entry::Free);
                    self.replay_store_failed();
                }
            }
            (Operation::Next(_), Some(Entry::Query { serial, .. })) => {
                self.replay.replace(slot, Entry::Query { serial, scan });
                if !success && !closing {
                    self.finish(time)?;
                }
            }
            (Operation::Cancel(_, remote), Some(entry))
                if entry.remote() == Some((remote, serial)) =>
            {
                self.replay.replace(slot, Entry::Free);
            }
            _ => return Err(Error::Stale),
        }
        Ok(())
    }

    fn original_scan(&self, operation: Ticket<'_>) -> Result<(Slot, Scan), Error> {
        if !self.original(operation) {
            return Err(Error::Stale);
        }
        let Kind::Replay(Operation::Start(slot)) = operation.kind else {
            return Err(Error::InvalidInput);
        };
        match self.replay.entry(slot) {
            Some(Entry::Query { serial, scan }) if serial == operation.serial => Ok((slot, scan)),
            _ => Err(Error::Stale),
        }
    }

    fn replay_compare(
        &mut self,
        slot: Slot,
        original: u64,
        stored: u64,
        time: Time,
    ) -> Result<bool, Error> {
        if stored <= self.replay.latest[slot.kind().index()] {
            return Ok(false);
        }
        self.finish(time)?;
        self.replay.replace(
            slot,
            Entry::Query {
                serial: original,
                scan: Scan::Cancel,
            },
        );
        Ok(true)
    }

    /// Compare an admitted scan against a durable floor without advancing it.
    /// Only a terminal callback can release the scan and permit a store.
    pub fn replay_floor(
        &mut self,
        operation: Ticket<'_>,
        stored: u64,
        time: Time,
    ) -> Result<(), Error> {
        let (slot, scan) = self.original_scan(operation)?;
        if self.phase == Phase::Closing {
            return Ok(());
        }
        if scan != Scan::Waiting {
            return Err(Error::WouldBlock);
        }
        self.replay_compare(slot, operation.serial, stored, time)?;
        Ok(())
    }

    /// Deliver a record or terminal callback to its original live scan.
    /// A terminal callback prevents further NEXT or STOP on that scan.
    pub fn replay_record(
        &mut self,
        operation: Ticket<'_>,
        value: Option<&[u8]>,
        time: Time,
    ) -> Result<(), Error> {
        let (slot, scan) = self.original_scan(operation)?;
        let Some(bytes) = value else {
            self.retire_replay_lease(slot, Remote::Query);
            let entry = if matches!(self.phase, Phase::Finishing | Phase::Closing)
                || scan == Scan::Cancel
            {
                Entry::Free
            } else {
                // A live iterator can read its own new row; wait for its real END.
                Entry::StoreReady
            };
            self.replay.replace(slot, entry);
            return Ok(());
        };
        if self.phase == Phase::Closing {
            return Ok(());
        }
        if scan != Scan::Waiting {
            return Err(Error::WouldBlock);
        }
        if let Ok(bytes) = <[u8; 8]>::try_from(bytes)
            && self.replay_compare(slot, operation.serial, u64::from_be_bytes(bytes), time)?
        {
            return Ok(());
        }
        self.replay.replace(
            slot,
            Entry::Query {
                serial: operation.serial,
                scan: Scan::Next,
            },
        );
        Ok(())
    }

    /// Retire a failed original scan and close without persisting an unverified replacement.
    pub fn replay_failed(&mut self, operation: Ticket<'_>, time: Time) -> Result<(), Error> {
        let (slot, _) = self.original_scan(operation)?;
        self.retire_replay_lease(slot, Remote::Query);
        self.replay.replace(slot, Entry::Free);
        self.finish(time)
    }

    /// Retire the original PEERSTORE store. A failed commit closes the peer.
    pub fn replay_stored(&mut self, operation: Ticket<'_>, success: bool) -> Result<(), Error> {
        if !self.original(operation) {
            return Err(Error::Stale);
        }
        let Kind::Replay(Operation::Store(slot)) = operation.kind else {
            return Err(Error::InvalidInput);
        };
        if !matches!(self.replay.entry(slot), Some(Entry::Store { serial, .. }) if serial == operation.serial)
        {
            return Err(Error::Stale);
        }
        self.retire_replay_lease(slot, Remote::Store);
        self.replay.replace(slot, Entry::Free);
        if !success {
            self.replay_store_failed();
            self.destroy();
        }
        Ok(())
    }

    fn retire_replay_lease(&mut self, slot: Slot, remote: Remote) {
        if self.leased.is_some_and(|ticket| match ticket.kind {
            Kind::Replay(Operation::Next(original)) => remote == Remote::Query && slot == original,
            Kind::Replay(Operation::Cancel(original, resource)) => {
                remote == resource && slot == original
            }
            _ => false,
        }) {
            self.leased = None;
        }
    }

    fn replay_store_failed(&mut self) {
        self.diagnostics.replay_store_failures =
            self.diagnostics.replay_store_failures.saturating_add(1);
    }
}
