//! Packed rows with one owner-controlled scheduling lane.

use super::{PackedEntry, PackedSlot, PackedSlots, SlotFifo, SlotLinks};
use gnunet_types::Error;

struct Row<T> {
    value: T,
    links: SlotLinks,
}

impl<T> Row<T> {
    fn links(&mut self) -> &mut SlotLinks {
        &mut self.links
    }
}

/// Packed rows with one FIFO membership per row.
///
/// Scheduling does not allocate or copy the value. Removing a row unlinks it
/// before its slot can be reused. A reusable slot does not prove the identity
/// of its current row; the caller still checks authority where needed.
pub struct QueuedSlots<T> {
    rows: PackedSlots<Row<T>>,
    ready: SlotFifo,
}

/// Storage reserved for a row and its queue links. Dropping it leaves the
/// slot vacant; publishing the row needs no allocation.
pub struct QueuedEntry<'a, T> {
    row: PackedEntry<'a, Row<T>>,
    ready: &'a mut SlotFifo,
}

impl<T> QueuedEntry<'_, T> {
    /// Publish the original row at the end of the schedule.
    pub fn insert_scheduled(self, value: T) -> PackedSlot {
        let (slot, rows) = self.row.insert_with_table(Row {
            value,
            links: SlotLinks::default(),
        });
        self.ready.schedule(rows, slot, Row::links);
        slot
    }
}

impl<T> QueuedSlots<T> {
    /// Set the maximum number of live rows, including unscheduled rows.
    pub fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: SlotFifo::default(),
        })
    }

    /// The maximum number of live rows.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.rows.limit()
    }

    /// The number of live rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether no live row remains.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Whether another row would exceed the limit.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    /// Reserve a vacant row before constructing a resource to be admitted.
    pub fn reserve_entry(&mut self) -> Result<QueuedEntry<'_, T>, Error> {
        Ok(QueuedEntry {
            row: self.rows.reserve_entry()?,
            ready: &mut self.ready,
        })
    }

    /// Borrow the value currently at this slot.
    #[must_use]
    pub fn get(&self, slot: PackedSlot) -> Option<&T> {
        self.rows.get(slot).map(|row| &row.value)
    }

    /// Borrow the value exclusively without exposing its queue links.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        self.rows.get_mut(slot).map(|row| &mut row.value)
    }

    /// Borrow all live values, including unscheduled ones, in packed order.
    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.rows.values().map(|row| &row.value)
    }

    /// Find the first live slot at or after the offset.
    #[must_use]
    pub fn first_slot_from(&self, offset: usize) -> Option<PackedSlot> {
        self.rows.first_slot_from(offset)
    }

    /// The number of queued rows.
    #[must_use]
    pub const fn scheduled_len(&self) -> usize {
        self.ready.len()
    }

    /// Borrow the oldest queued row.
    #[must_use]
    pub fn scheduled_front(&self) -> Option<(PackedSlot, &T)> {
        let slot = self.ready.front()?;
        Some((slot, self.scheduled_value(slot)))
    }

    /// Queue a live row at the tail. An already queued row keeps its position.
    /// Returns false for a vacant slot.
    pub fn schedule(&mut self, slot: PackedSlot) -> bool {
        self.ready.schedule(&mut self.rows, slot, Row::links)
    }

    /// Remove a row from the schedule, keeping its value live.
    /// Returns false for a vacant slot.
    pub fn disarm(&mut self, slot: PackedSlot) -> bool {
        self.ready.remove(&mut self.rows, slot, Row::links)
    }

    /// Disarm and borrow the oldest queued row. Its value stays live.
    pub fn pop_scheduled(&mut self) -> Option<&T> {
        let slot = self.ready.pop(&mut self.rows, Row::links)?;
        Some(self.scheduled_value(slot))
    }

    /// Unlink and take the original value, retaining small backing storage.
    pub fn remove_retaining_initial_capacity(&mut self, slot: PackedSlot) -> Option<T> {
        if !self.disarm(slot) {
            return None;
        }
        self.rows
            .remove_retaining_initial_capacity(slot)
            .map(|row| row.value)
    }

    /// Trim excess backing storage while preserving live slots and queue order.
    pub fn reclaim_sparse_capacity(&mut self) {
        self.rows.reclaim_sparse_capacity();
    }

    /// Drop every row and release its backing storage.
    pub fn clear(&mut self) {
        self.ready = SlotFifo::default();
        self.rows.clear();
    }

    #[expect(
        clippy::expect_used,
        reason = "only this table's private FIFO supplies the slot, and removal unlinks first"
    )]
    fn scheduled_value(&self, slot: PackedSlot) -> &T {
        self.get(slot).expect("live queued row")
    }
}
