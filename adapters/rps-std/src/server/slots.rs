//! Live native owners with one indexed alarm per phase on their stable slots.

use super::{Fault, Instant};
use gnunet_resources::{PackedEntry, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::slot_heap::{Cell, Heap};

pub(super) use gnunet_resources::PackedSlot as Slot;

pub(super) trait Timed<const N: usize> {
    fn alarms(&self) -> [Option<Instant>; N];
}

struct Keys<const N: usize> {
    times: [Option<Instant>; N],
    ranks: [Cell; N],
}

impl<const N: usize> Default for Keys<N> {
    fn default() -> Self {
        Self {
            times: [None; N],
            ranks: [Cell::EMPTY; N],
        }
    }
}

struct Alarms<const N: usize> {
    slots: Vec<Keys<N>>,
    order: [Heap; N],
}

impl<const N: usize> Alarms<N> {
    fn replace(&mut self, slot: Slot, times: [Option<Instant>; N]) {
        let offset = slot.offset();
        for (phase, at) in times.into_iter().enumerate() {
            if self.slots[offset].times[phase] == at {
                continue;
            }
            self.slots[offset].times[phase] = at;
            self.order[phase].update(
                &mut self.slots,
                offset,
                |entry| &mut entry.ranks[phase],
                |entry, _| entry.times[phase],
            );
        }
    }
}

pub(super) struct Entry<'a, T, const N: usize> {
    row: PackedEntry<'a, T>,
    alarms: &'a mut Alarms<N>,
}

impl<T: Timed<N>, const N: usize> Entry<'_, T, N> {
    pub(super) const fn slot(&self) -> Slot {
        self.row.slot()
    }

    pub(super) fn insert(self, value: T) -> Slot {
        let times = value.alarms();
        let slot = self.row.insert(value);
        if self.alarms.slots.len() < slot.after() {
            self.alarms.slots.resize_with(slot.after(), Keys::default);
        }
        self.alarms.replace(slot, times);
        slot
    }
}

pub(super) struct NativeSlots<T, const N: usize = 1> {
    rows: PackedSlots<T>,
    alarms: Alarms<N>,
}

impl<T: Timed<N>, const N: usize> NativeSlots<T, N> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            alarms: Alarms {
                slots: Vec::new(),
                order: core::array::from_fn(|_| Heap::default()),
            },
        })
    }

    pub(super) fn reserve(&mut self) -> Result<Entry<'_, T, N>, Fault> {
        let limit = self.rows.limit();
        let row = self.rows.reserve_entry()?;
        let additional = row.slot().after().saturating_sub(self.alarms.slots.len());
        try_reserve_bounded(&mut self.alarms.slots, limit, additional)?;
        Ok(Entry {
            row,
            alarms: &mut self.alarms,
        })
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&T> {
        self.rows.get(slot)
    }

    pub(super) fn edit<R>(&mut self, slot: Slot, edit: impl FnOnce(&mut T) -> R) -> Option<R> {
        let row = self.rows.get_mut(slot)?;
        let result = edit(row);
        self.alarms.replace(slot, row.alarms());
        Some(result)
    }

    pub(super) fn remove(&mut self, slot: Slot) -> Option<T> {
        let row = self.rows.remove_retaining_initial_capacity(slot)?;
        self.alarms.replace(slot, [None; N]);
        self.alarms.slots.truncate(self.rows.extent());
        if self.rows.is_empty() && self.alarms.slots.capacity() > 4 {
            self.alarms.slots = Vec::new();
        } else {
            reclaim_sparse(&mut self.alarms.slots);
        }
        self.rows.reclaim_sparse_capacity();
        Some(row)
    }

    pub(super) fn first(&self, phase: usize) -> Option<(Instant, Slot)> {
        let entries = &self.alarms.slots;
        let index = self.alarms.order[phase].first(entries, |entry| &entry.ranks[phase])?;
        Some((entries[index].times[phase]?, Slot::from_offset(index)?))
    }

    pub(super) fn next(&self, offset: usize) -> Option<Slot> {
        self.ordered_from(offset).next().map(|(slot, _)| slot)
    }

    pub(super) fn ordered_from(&self, offset: usize) -> impl Iterator<Item = (Slot, &T)> {
        self.rows.ordered_from(offset)
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn limit(&self) -> usize {
        self.rows.limit()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Slot, &T)> {
        self.rows.iter()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &T> {
        self.rows.values()
    }
}
