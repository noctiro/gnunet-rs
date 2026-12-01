//! Stable channel rows and their indexed application and peer work.

use super::{
    ChannelRecord, ChannelRef,
    membership::{Links, Membership},
};
use core::cmp::Ordering;
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(super) enum Signal {
    Vacant = 1 << 0,
    LocalOpen = 1 << 1,
    PeerOpen = 1 << 2,
    CancelOpen = 1 << 3,
    PeerClose = 1 << 4,
    PeerSend = 1 << 5,
    ReceiveDone = 1 << 6,
    Identity = 1 << 7,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Signals(u8);

impl Signals {
    pub(super) const fn one(signal: Signal) -> Self {
        Self(signal as u8)
    }

    pub(super) fn add(&mut self, signal: Signal) {
        self.0 |= signal as u8;
    }

    fn has(self, signal: Signal) -> bool {
        self.0 & signal as u8 != 0
    }

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Caller-owned stable channel metadata. Payload bytes remain in their pool.
#[derive(Clone, Copy)]
pub struct ChannelSlot {
    record: Option<ChannelRecord>,
    pub(super) links: Links,
    signals: Signals,
    subtree: Signals,
}

impl ChannelSlot {
    /// Empty fixed endpoint metadata.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            record: None,
            links: Links::new(),
            signals: Signals::one(Signal::Vacant),
            subtree: Signals::one(Signal::Vacant),
        }
    }

    pub(super) fn record(&self) -> Option<&ChannelRecord> {
        self.record.as_ref()
    }
}

impl Default for ChannelSlot {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) struct Channels<'slots> {
    rows: &'slots mut [ChannelSlot],
}

impl<'slots> Channels<'slots> {
    pub(super) fn new(rows: &'slots mut [ChannelSlot]) -> Result<Self, Error> {
        u32::try_from(rows.len()).map_err(|_| Error::Capacity)?;
        if rows.iter().any(|row| row.record.is_some()) {
            return Err(Error::Conflict);
        }
        for row in &mut *rows {
            row.links = Links::new();
            row.signals = Signals::one(Signal::Vacant);
            row.subtree = row.signals;
        }
        Ok(Self { rows })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn record(&self, slot: usize) -> Option<&ChannelRecord> {
        self.rows.get(slot)?.record()
    }

    pub(super) fn members(
        &self,
        membership: Membership,
    ) -> impl Iterator<Item = (usize, &ChannelRecord)> + Clone {
        membership.rows(self.rows)
    }

    pub(super) fn vacant(&self) -> Option<usize> {
        search(self.rows, 0, Signal::Vacant, &mut |slot, _| Some(slot))
    }

    pub(super) fn has(&self, signal: Signal) -> bool {
        aggregate(self.rows).has(signal)
    }

    pub(super) fn first(&self, signal: Signal) -> Option<(usize, &ChannelRecord)> {
        self.find(signal, |slot, record| Some((slot, record)))
    }

    pub(super) fn find<'a, R>(
        &'a self,
        signal: Signal,
        mut select: impl FnMut(usize, &'a ChannelRecord) -> Option<R>,
    ) -> Option<R> {
        search(self.rows, 0, signal, &mut |slot, row| {
            select(slot, row.record()?)
        })
    }

    pub(super) fn visit<'a>(
        &'a self,
        signal: Signal,
        mut visit: impl FnMut(usize, &'a ChannelRecord),
    ) {
        self.find(signal, |slot, record| {
            visit(slot, record);
            None::<()>
        });
    }

    pub(super) fn insert(
        &mut self,
        membership: &mut Membership,
        slot: usize,
        record: ChannelRecord,
    ) -> Result<(), Error> {
        let row = self.rows.get(slot).ok_or(Error::Capacity)?;
        if row.record.is_some() {
            return Err(Error::Conflict);
        }
        membership.link(self.rows, slot)?;
        self.rows[slot].record = Some(record);
        refresh(self.rows, slot);
        Ok(())
    }

    pub(super) fn remove(&mut self, membership: Option<&mut Membership>, slot: usize) {
        if let Some(membership) = membership {
            membership.unlink(self.rows, slot);
        }
        let row = &mut self.rows[slot];
        row.record = None;
        row.links = Links::new();
        refresh(self.rows, slot);
    }

    pub(super) fn edit<R>(
        &mut self,
        reference: ChannelRef,
        change: impl FnOnce(&mut ChannelRecord) -> R,
    ) -> Result<R, Error> {
        let slot = reference.index();
        let entry = Edit {
            rows: self.rows,
            slot,
        };
        let record = entry
            .rows
            .get_mut(slot)
            .and_then(|row| row.record.as_mut())
            .filter(|record| record.is_original(reference))
            .ok_or(Error::StaleGeneration)?;
        Ok(change(record))
    }
}

struct Edit<'a> {
    rows: &'a mut [ChannelSlot],
    slot: usize,
}

impl Drop for Edit<'_> {
    fn drop(&mut self) {
        if self.slot < self.rows.len() {
            refresh(self.rows, self.slot);
        }
    }
}

fn refresh(rows: &mut [ChannelSlot], slot: usize) {
    let row = &mut rows[slot];
    let signals = row
        .record
        .as_ref()
        .map_or(Signals::one(Signal::Vacant), ChannelRecord::signals);
    if signals != row.signals {
        row.signals = signals;
        rebuild_path(rows, slot);
    }
}

// The midpoint of each range is its root. The physical row stores the union
// for that range as well as its own signals. A change touches one root path;
// searches discard whole ranges and yield rows in their original slot order.
fn aggregate(rows: &[ChannelSlot]) -> Signals {
    rows.get(rows.len() / 2)
        .map_or(Signals::default(), |row| row.subtree)
}

fn rebuild_path(rows: &mut [ChannelSlot], slot: usize) -> Signals {
    let middle = rows.len() / 2;
    let (left, rest) = rows.split_at_mut(middle);
    let Some((row, right)) = rest.split_first_mut() else {
        return Signals::default();
    };
    let (left, right) = match slot.cmp(&middle) {
        Ordering::Less => (rebuild_path(left, slot), aggregate(right)),
        Ordering::Equal => (aggregate(left), aggregate(right)),
        Ordering::Greater => (aggregate(left), rebuild_path(right, slot - middle - 1)),
    };
    row.subtree = row.signals.union(left).union(right);
    row.subtree
}

fn search<'a, R>(
    rows: &'a [ChannelSlot],
    offset: usize,
    signal: Signal,
    select: &mut impl FnMut(usize, &'a ChannelSlot) -> Option<R>,
) -> Option<R> {
    let middle = rows.len() / 2;
    let row = rows.get(middle)?;
    if !row.subtree.has(signal) {
        return None;
    }
    search(&rows[..middle], offset, signal, select).or_else(|| {
        let slot = offset + middle;
        if row.signals.has(signal)
            && let Some(value) = select(slot, row)
        {
            return Some(value);
        }
        search(&rows[middle + 1..], slot + 1, signal, select)
    })
}
