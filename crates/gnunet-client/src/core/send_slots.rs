//! Fixed send metadata: a vacant row carries its next-free link in place.

use super::{Error, SendRecord};
use core::num::{NonZeroU32, NonZeroU64};

/// Stable coordinate for the original send in a client-local table.
/// Equal coordinates can name different generations; keep the full send ID.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SendSlot(NonZeroU32);

impl SendSlot {
    const FIRST: Self = Self(NonZeroU32::MIN);

    fn from_index(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }

    /// Zero-based index in the original client's send table.
    #[must_use]
    pub const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Vacant(Option<SendSlot>),
    Retained(SendRecord),
}

#[derive(Clone, Copy)]
struct Slot {
    sequence: u64,
    entry: Entry,
}

pub(super) struct Allocation {
    pub(super) slot: SendSlot,
    pub(super) sequence: NonZeroU64,
}

pub(super) struct SendSlots<const S: usize> {
    slots: [Slot; S],
    vacant: Option<SendSlot>,
    last_sequence: u64,
}

impl<const S: usize> SendSlots<S> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            slots: core::array::from_fn(|index| Slot {
                sequence: 0,
                entry: Entry::Vacant((index + 1 < limit).then(|| SendSlot::from_index(index + 1))),
            }),
            vacant: (limit != 0).then_some(SendSlot::FIRST),
            last_sequence: 0,
        }
    }

    pub(super) const fn available(&self) -> bool {
        self.vacant.is_some() && self.last_sequence != u64::MAX
    }

    // A builder can refuse without consuming a slot or an admission sequence.
    pub(super) fn admit<T>(
        &mut self,
        build: impl FnOnce(SendSlot) -> Result<(SendRecord, T), Error>,
    ) -> Result<(Allocation, T), Error> {
        let index = self.vacant.ok_or(Error::Capacity)?;
        let slot = &mut self.slots[index.index()];
        let Entry::Vacant(next) = slot.entry else {
            return Err(Error::Stale);
        };
        let sequence = self
            .last_sequence
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Capacity)?;
        let (record, result) = build(index)?;
        slot.sequence = sequence.get();
        slot.entry = Entry::Retained(record);
        self.vacant = next;
        self.last_sequence = sequence.get();
        Ok((
            Allocation {
                slot: index,
                sequence,
            },
            result,
        ))
    }

    pub(super) fn record(&self, index: SendSlot) -> Option<&SendRecord> {
        match &self.slots.get(index.index())?.entry {
            Entry::Retained(record) => Some(record),
            Entry::Vacant(_) => None,
        }
    }

    pub(super) fn contains(&self, index: SendSlot, sequence: NonZeroU64) -> bool {
        self.slots.get(index.index()).is_some_and(|slot| {
            slot.sequence == sequence.get() && matches!(slot.entry, Entry::Retained(_))
        })
    }

    pub(super) fn record_mut(&mut self, index: SendSlot) -> Option<&mut SendRecord> {
        match &mut self.slots.get_mut(index.index())?.entry {
            Entry::Retained(record) => Some(record),
            Entry::Vacant(_) => None,
        }
    }

    pub(super) fn current_mut(&mut self, index: SendSlot) -> Option<(NonZeroU64, &mut SendRecord)> {
        let slot = self.slots.get_mut(index.index())?;
        match &mut slot.entry {
            Entry::Retained(record) => Some((NonZeroU64::new(slot.sequence)?, record)),
            Entry::Vacant(_) => None,
        }
    }

    pub(super) fn retained_mut(&mut self) -> impl Iterator<Item = &mut SendRecord> {
        self.slots.iter_mut().filter_map(|slot| {
            if let Entry::Retained(record) = &mut slot.entry {
                Some(record)
            } else {
                None
            }
        })
    }

    pub(super) fn take(&mut self, index: SendSlot) -> Option<SendRecord> {
        let slot = self.slots.get_mut(index.index())?;
        let Entry::Retained(record) = slot.entry else {
            return None;
        };
        slot.entry = Entry::Vacant(self.vacant);
        self.vacant = Some(index);
        Some(record)
    }
}
