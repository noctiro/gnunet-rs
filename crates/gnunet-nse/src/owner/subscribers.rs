//! Stable subscriber identities, revision coalescing and ordered notification leases.

use super::{Service, Stamp};
use core::{num::NonZeroU64, ptr};
use gnunet_types::Error;
use gnunet_wire::official::nse;

/// One original NSE subscriber connection, never a wire field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubscriberId<'i> {
    stamp: Stamp<'i>,
    slot: usize,
}

impl SubscriberId<'_> {
    /// The reusable storage offset. Only the full identity identifies its occupant.
    #[must_use]
    pub const fn slot(self) -> usize {
        self.slot
    }
}

/// Completion authority for one original estimate write on one subscriber.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NotificationId<'i> {
    stamp: Stamp<'i>,
    slot: usize,
}

/// Immutable public estimate and the identity of its original write.
#[derive(Clone, Copy, Debug)]
pub struct Notification<'i> {
    subscriber: SubscriberId<'i>,
    serial: u64,
    estimate: nse::Estimate,
}

impl<'i> Notification<'i> {
    /// Original subscriber connection.
    #[must_use]
    pub const fn subscriber(self) -> SubscriberId<'i> {
        self.subscriber
    }

    /// Original completion identity to retain alongside the encoded estimate.
    pub const fn id(self) -> NotificationId<'i> {
        NotificationId {
            stamp: Stamp {
                brand: self.subscriber.stamp.brand,
                serial: self.serial,
            },
            slot: self.subscriber.slot,
        }
    }

    /// Encode the original estimate; a short destination returns a capacity error.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        self.estimate.encode(output)
    }

    /// Public observation with its original logical time sample.
    #[must_use]
    pub const fn estimate(self) -> nse::Estimate {
        self.estimate
    }
}

#[derive(Clone, Copy)]
enum Snapshot {
    Requested,
    Current(NonZeroU64),
    Writing { serial: u64, revision: NonZeroU64 },
}

impl Snapshot {
    fn ready_at(self) -> Option<NonZeroU64> {
        match self {
            Self::Requested => Some(NonZeroU64::MIN),
            Self::Current(seen) => seen.checked_add(1),
            Self::Writing { .. } => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Subscriber {
    serial: u64,
    snapshot: Snapshot,
}

#[derive(Clone, Copy)]
struct Availability {
    vacancy: bool,
    ready_at: Option<NonZeroU64>,
}

impl Availability {
    const EMPTY: Self = Self {
        vacancy: false,
        ready_at: None,
    };
    const VACANT: Self = Self {
        vacancy: true,
        ready_at: None,
    };

    fn merge(self, other: Self) -> Self {
        let ready_at = match (self.ready_at, other.ready_at) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (left, right) => left.or(right),
        };
        Self {
            vacancy: self.vacancy || other.vacancy,
            ready_at,
        }
    }

    fn ready(self, revision: NonZeroU64) -> bool {
        self.ready_at.is_some_and(|at| at <= revision)
    }
}

#[derive(Clone, Copy)]
struct Row {
    subscriber: Option<Subscriber>,
    summary: Availability,
}

impl Row {
    const VACANT: Self = Self {
        subscriber: None,
        summary: Availability::VACANT,
    };

    fn local(&self) -> Availability {
        let Some(subscriber) = self.subscriber else {
            return Availability::VACANT;
        };
        Availability {
            vacancy: false,
            ready_at: subscriber.snapshot.ready_at(),
        }
    }

    fn summary(rows: &[Self]) -> Availability {
        rows.get(rows.len() / 2)
            .map_or(Availability::EMPTY, |row| row.summary)
    }
}

struct SlotWord {
    live: u64,
    idle: u64,
    ready: u64,
}

impl SlotWord {
    const WIDTH: usize = u64::BITS as usize;
    const EMPTY: Self = Self {
        live: 0,
        idle: 0,
        ready: 0,
    };

    fn set(&mut self, slot: usize, subscriber: Option<Subscriber>, revision: NonZeroU64) {
        let bit = 1_u64 << slot;
        let Some(subscriber) = subscriber else {
            self.live &= !bit;
            self.idle &= !bit;
            self.ready &= !bit;
            return;
        };
        self.live |= bit;
        if matches!(subscriber.snapshot, Snapshot::Writing { .. }) {
            self.idle &= !bit;
        } else {
            self.idle |= bit;
        }
        if subscriber
            .snapshot
            .ready_at()
            .is_some_and(|at| at <= revision)
        {
            self.ready |= bit;
        } else {
            self.ready &= !bit;
        }
    }

    fn next_ready(&self, cursor: usize) -> Option<usize> {
        let rotated = self.ready.rotate_right(cursor as u32);
        (rotated != 0).then(|| (cursor + rotated.trailing_zeros() as usize) % Self::WIDTH)
    }
}

// Availability fits in one word for small tables. In larger tables the
// midpoint of each range caches its subtree's availability, so point changes
// and ordered searches visit logarithmically many rows. A new estimate marks
// idle slots ready through the index without visiting them.
pub(super) struct Subscribers<const S: usize> {
    rows: [Row; S],
    word: SlotWord,
    revision: NonZeroU64,
    cursor: usize,
}

impl<const S: usize> Subscribers<S> {
    const INLINE: bool = S <= SlotWord::WIDTH;

    pub(super) const fn new() -> Self {
        Self {
            rows: [Row::VACANT; S],
            word: SlotWord::EMPTY,
            revision: NonZeroU64::MIN,
            cursor: 0,
        }
    }

    pub(super) fn next_revision(&self) -> Result<NonZeroU64, Error> {
        self.revision.checked_add(1).ok_or(Error::Overflow)
    }

    pub(super) fn changed(&mut self) -> Result<(), Error> {
        self.revision = self.next_revision()?;
        if Self::INLINE {
            self.word.ready = self.word.idle;
        }
        Ok(())
    }

    fn find(
        rows: &[Row],
        from: usize,
        matching: impl Fn(Availability) -> bool + Copy,
    ) -> Option<usize> {
        if from >= rows.len() {
            return None;
        }
        let middle = rows.len() / 2;
        let (left, rest) = rows.split_at(middle);
        let (row, right) = rest.split_first()?;
        if !matching(row.summary) {
            return None;
        }
        if let Some(slot) = Self::find(left, from, matching) {
            return Some(slot);
        }
        if from <= middle && matching(row.local()) {
            return Some(middle);
        }
        let base = middle + 1;
        Self::find(right, from.saturating_sub(base), matching).map(|slot| base + slot)
    }

    fn vacant(&self) -> Option<usize> {
        if Self::INLINE {
            let slot = self.word.live.trailing_ones() as usize;
            return (slot < S).then_some(slot);
        }
        Self::find(&self.rows, 0, |availability| availability.vacancy)
    }

    fn next_ready(&self) -> Option<usize> {
        if Self::INLINE {
            return self.word.next_ready(self.cursor);
        }
        let ready = |availability: Availability| availability.ready(self.revision);
        if !ready(Row::summary(&self.rows)) {
            return None;
        }
        if self
            .rows
            .get(self.cursor)
            .is_some_and(|row| ready(row.local()))
        {
            return Some(self.cursor);
        }
        Self::find(&self.rows, self.cursor, ready).or_else(|| Self::find(&self.rows, 0, ready))
    }

    fn set(&mut self, slot: usize, value: Option<Subscriber>) {
        fn set(rows: &mut [Row], slot: usize, value: Option<Subscriber>) {
            let middle = rows.len() / 2;
            let (left, rest) = rows.split_at_mut(middle);
            let Some((row, right)) = rest.split_first_mut() else {
                return;
            };
            match slot.cmp(&middle) {
                core::cmp::Ordering::Less => set(left, slot, value),
                core::cmp::Ordering::Greater => set(right, slot - middle - 1, value),
                core::cmp::Ordering::Equal => row.subscriber = value,
            }
            row.summary = row
                .local()
                .merge(Row::summary(left))
                .merge(Row::summary(right));
        }
        debug_assert!(slot < S);
        if Self::INLINE {
            self.rows[slot].subscriber = value;
            self.word.set(slot, value, self.revision);
        } else {
            set(&mut self.rows, slot, value);
        }
    }

    pub(super) fn retire_writes(&mut self) {
        fn revoke(rows: &mut [Row], revision: NonZeroU64) -> Availability {
            let (left, rest) = rows.split_at_mut(rows.len() / 2);
            let Some((row, right)) = rest.split_first_mut() else {
                return Availability::EMPTY;
            };
            if let Some(subscriber) = &mut row.subscriber
                && matches!(subscriber.snapshot, Snapshot::Writing { .. })
            {
                // The subsequent revision change makes this row ready again.
                subscriber.snapshot = Snapshot::Current(revision);
            }
            row.summary = row
                .local()
                .merge(revoke(left, revision))
                .merge(revoke(right, revision));
            row.summary
        }
        if Self::INLINE {
            let mut writing = self.word.live & !self.word.idle;
            while writing != 0 {
                let slot = writing.trailing_zeros() as usize;
                writing &= writing - 1;
                if let Some(mut subscriber) = self.rows[slot].subscriber {
                    subscriber.snapshot = Snapshot::Current(self.revision);
                    self.set(slot, Some(subscriber));
                }
            }
        } else {
            revoke(&mut self.rows, self.revision);
        }
    }
}

impl<'i, const P: usize, const S: usize> Service<'i, P, S> {
    /// Apply exact START321 and reserve the first vacant subscriber slot.
    ///
    /// # Errors
    /// Refuses invalid framing, a closed owner, a full table or exhausted IDs.
    pub fn subscribe(&mut self, start: &[u8]) -> Result<SubscriberId<'i>, Error> {
        self.live()?;
        nse::decode_start(start)?;
        let slot = self.subscribers.vacant().ok_or(Error::Capacity)?;
        self.register_subscriber(slot)
    }

    /// Apply exact START321 in a vacant slot matching the host's physical connection.
    ///
    /// # Errors
    /// Refuses invalid framing, a closed owner, an unavailable slot or exhausted IDs.
    pub fn subscribe_at(&mut self, slot: usize, start: &[u8]) -> Result<SubscriberId<'i>, Error> {
        self.live()?;
        nse::decode_start(start)?;
        let row = self.subscribers.rows.get(slot).ok_or(Error::Capacity)?;
        if row.subscriber.is_some() {
            return Err(Error::Conflict);
        }
        self.register_subscriber(slot)
    }

    fn register_subscriber(&mut self, slot: usize) -> Result<SubscriberId<'i>, Error> {
        let stamp = self.fresh()?.0;
        self.subscribers.set(
            slot,
            Some(Subscriber {
                serial: stamp.serial,
                snapshot: Snapshot::Requested,
            }),
        );
        Ok(SubscriberId { stamp, slot })
    }

    fn subscriber(&self, id: SubscriberId<'i>) -> Result<Subscriber, Error> {
        self.live()?;
        self.subscribers
            .rows
            .get(id.slot)
            .and_then(|row| row.subscriber)
            .filter(|sub| ptr::eq(self.brand, id.stamp.brand) && sub.serial == id.stamp.serial)
            .ok_or(Error::Stale)
    }

    /// Apply another exact START321 on the same original subscribed stream.
    /// An accepted request requires a fresh snapshot even at the same estimate revision.
    ///
    /// # Errors
    /// Refuses invalid framing or a stale subscriber. Returns WouldBlock while
    /// a previous snapshot is requested or its original writer still owns it.
    pub fn refresh_subscription(
        &mut self,
        id: SubscriberId<'i>,
        start: &[u8],
    ) -> Result<(), Error> {
        let mut subscriber = self.subscriber(id)?;
        nse::decode_start(start)?;
        if !matches!(subscriber.snapshot, Snapshot::Current(_)) {
            return Err(Error::WouldBlock);
        }
        subscriber.snapshot = Snapshot::Requested;
        self.subscribers.set(id.slot, Some(subscriber));
        Ok(())
    }

    /// Retire the original subscriber connection without acknowledging any other stream.
    ///
    /// # Errors
    /// Refuses a closed owner or a retired or foreign subscriber.
    pub fn unsubscribe(&mut self, id: SubscriberId<'i>) -> Result<(), Error> {
        self.subscriber(id)?;
        self.subscribers.set(id.slot, None);
        Ok(())
    }

    /// Lease the latest unseen or requested estimate for this subscriber only.
    /// Its writer retains the returned ID until [Self::notified].
    ///
    /// # Errors
    /// Refuses a closed owner, a retired or foreign subscriber or exhausted IDs.
    pub fn notification_for(
        &mut self,
        subscriber: SubscriberId<'i>,
        now: u64,
    ) -> Result<Option<Notification<'i>>, Error> {
        let sub = self.subscriber(subscriber)?;
        let row = &self.subscribers.rows[subscriber.slot];
        if !row.local().ready(self.subscribers.revision) {
            return Ok(None);
        }
        self.lease_notification(subscriber.slot, sub, now, Ok)
            .map(Some)
    }

    /// Fairly lease one immutable notification; later revisions coalesce behind its write.
    ///
    /// # Errors
    /// Refuses a closed owner or exhausted IDs.
    pub fn next_notification(&mut self, now: u64) -> Result<Option<Notification<'i>>, Error> {
        self.admit_notification(now, Ok)
    }

    /// Lease one ready notification only if its writer admits the original output.
    /// The callback runs only for a ready subscriber and can encode the estimate into
    /// bounded storage. After success it must retain the original ID until completion.
    ///
    /// # Errors
    /// Refuses a closed owner or exhausted IDs. On admission error, no write may have
    /// been retained by the callback; the subscriber remains eligible for a later lease.
    pub fn admit_notification<T>(
        &mut self,
        now: u64,
        admit: impl FnOnce(Notification<'i>) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        self.live()?;
        let Some(slot) = self.subscribers.next_ready() else {
            return Ok(None);
        };
        let subscriber = self.subscribers.rows[slot].subscriber.ok_or(Error::Stale)?;
        let receipt = self.lease_notification(slot, subscriber, now, admit)?;
        self.subscribers.cursor = slot + 1;
        Ok(Some(receipt))
    }

    fn lease_notification<T>(
        &mut self,
        slot: usize,
        mut sub: Subscriber,
        now: u64,
        admit: impl FnOnce(Notification<'i>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let subscriber = SubscriberId {
            stamp: Stamp {
                brand: self.brand,
                serial: sub.serial,
            },
            slot,
        };
        let serial = self.fresh()?.0.serial;
        let estimate = self.summary()?.estimate(now);
        let receipt = admit(Notification {
            subscriber,
            serial,
            estimate,
        })?;
        sub.snapshot = Snapshot::Writing {
            serial,
            revision: self.subscribers.revision,
        };
        self.subscribers.set(slot, Some(sub));
        Ok(receipt)
    }

    /// Actual full native completion returns only the original notification's capacity.
    ///
    /// # Errors
    /// Refuses a closed owner or a stale, foreign or already completed notification.
    pub fn notified(&mut self, id: NotificationId<'i>) -> Result<(), Error> {
        self.live()?;
        if !ptr::eq(self.brand, id.stamp.brand) {
            return Err(Error::Stale);
        }
        let mut sub = self
            .subscribers
            .rows
            .get(id.slot)
            .and_then(|row| row.subscriber)
            .ok_or(Error::Stale)?;
        let Snapshot::Writing { serial, revision } = sub.snapshot else {
            return Err(Error::Stale);
        };
        // Write serials are unique within the service, including across slot reuse.
        if serial != id.stamp.serial {
            return Err(Error::Stale);
        }
        sub.snapshot = Snapshot::Current(revision);
        self.subscribers.set(id.slot, Some(sub));
        Ok(())
    }
}
