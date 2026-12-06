//! One queue position per slot, with no allocation on scheduling or removal.

use super::{PackedSlot, PackedSlots};

mod sealed {
    use super::{PackedSlot, PackedSlots};

    pub trait Rows<Row> {
        fn fifo_row_mut(&mut self, slot: PackedSlot) -> Option<&mut Row>;

        fn fifo_rows_mut<const N: usize>(
            &mut self,
            slots: [PackedSlot; N],
        ) -> Option<[&mut Row; N]>;
    }

    impl<Row> Rows<Row> for PackedSlots<Row> {
        fn fifo_row_mut(&mut self, slot: PackedSlot) -> Option<&mut Row> {
            self.get_mut(slot)
        }

        fn fifo_rows_mut<const N: usize>(
            &mut self,
            slots: [PackedSlot; N],
        ) -> Option<[&mut Row; N]> {
            self.get_disjoint_mut(slots)
        }
    }

    impl<Row> Rows<Row> for [Row] {
        fn fifo_row_mut(&mut self, slot: PackedSlot) -> Option<&mut Row> {
            self.get_mut(slot.offset())
        }

        fn fifo_rows_mut<const N: usize>(
            &mut self,
            slots: [PackedSlot; N],
        ) -> Option<[&mut Row; N]> {
            self.get_disjoint_mut(slots.map(PackedSlot::offset)).ok()
        }
    }
}

/// Storage indexed by the stable locations used in [`SlotFifo`].
/// Implemented by [`PackedSlots<T>`] and slices; a slice uses slot offsets.
pub trait SlotRows: sealed::Rows<Self::Row> {
    /// Type of a row containing the queue's link field.
    type Row;
}

impl<Row> SlotRows for PackedSlots<Row> {
    type Row = Row;
}

impl<Row> SlotRows for [Row] {
    type Row = Row;
}

/// Intrusive links stored by the slot owner for one queue membership.
///
/// A shared link field uses a key that identifies the owning queue within its
/// table. A dedicated link field can use the default, zero-sized key.
#[derive(Default)]
pub struct SlotLinks<K = ()> {
    // A head points to its own slot. None means detached, even for singletons.
    previous: Option<PackedSlot>,
    next: Option<PackedSlot>,
    owner: K,
}

impl<K: Copy> SlotLinks<K> {
    /// The owning queue's key, including for a one-row queue.
    #[must_use]
    pub fn owner(&self) -> Option<K> {
        self.previous.map(|_| self.owner)
    }
}

impl<K> SlotLinks<K> {
    /// The next member of this slot's queue, if any.
    #[must_use]
    pub const fn next(&self) -> Option<PackedSlot> {
        self.next
    }
}

/// Insertion order over stable slots, with links kept in their original rows.
///
/// For a single scheduling lane, [`super::QueuedSlots`] owns the rows and their
/// queue together. Use this index when an owner coordinates multiple indexes.
///
/// Keep the queue with its slot table and link field. Queues sharing a field
/// must have distinct keys and drain before their keys are reused. Unlink a
/// row before removing it or moving its slice index. Resolve stale identities
/// at the table owner before calling queue operations.
pub struct SlotFifo<K = ()> {
    first: Option<PackedSlot>,
    last: Option<PackedSlot>,
    len: u32,
    owner: K,
}

impl Default for SlotFifo {
    fn default() -> Self {
        Self::new(())
    }
}

impl<K> SlotFifo<K> {
    /// Create an empty FIFO for this key. Use the unit key for a dedicated field.
    #[must_use]
    pub const fn new(owner: K) -> Self {
        Self {
            first: None,
            last: None,
            len: 0,
            owner,
        }
    }

    /// The number of slots in the queue.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether there are no queued slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The first queued slot.
    #[must_use]
    pub const fn front(&self) -> Option<PackedSlot> {
        self.first
    }

    /// The last queued slot.
    #[must_use]
    pub const fn back(&self) -> Option<PackedSlot> {
        self.last
    }
}

impl<K: Copy + Eq> SlotFifo<K> {
    /// Append a present slot unless it is already queued here. Returns false
    /// for a vacant slot or one linked to another queue.
    ///
    /// # Panics
    /// Panics if the queue's linked rows disagree with the supplied table or
    /// link field. The owner must not remove rows before unlinking them.
    pub fn schedule<R: SlotRows + ?Sized>(
        &mut self,
        rows: &mut R,
        slot: PackedSlot,
        links: impl Fn(&mut R::Row) -> &mut SlotLinks<K>,
    ) -> bool {
        if let Some(last) = self.last {
            if slot == last {
                let row = rows.fifo_row_mut(slot).map(&links);
                assert!(
                    row.is_some_and(|row| row.owner() == Some(self.owner) && row.next.is_none()),
                    "inconsistent FIFO tail row"
                );
                return true;
            }
            let Some([row, tail]) = rows
                .fifo_rows_mut([slot, last])
                .map(|rows| rows.map(&links))
            else {
                assert!(
                    self.first != Some(slot) && rows.fifo_row_mut(slot).is_none(),
                    "missing FIFO head or tail row"
                );
                return false;
            };
            if let Some(owner) = row.owner() {
                return owner == self.owner
                    && (row.previous != Some(slot) || self.first == Some(slot));
            }
            assert!(
                self.first.is_some()
                    && self.len < u32::MAX
                    && row.next.is_none()
                    && tail.owner() == Some(self.owner)
                    && tail.next.is_none()
                    && (self.first == Some(last)) == (tail.previous == Some(last)),
                "inconsistent FIFO tail or detached row"
            );
            row.previous = Some(last);
            row.owner = self.owner;
            tail.next = Some(slot);
        } else {
            let Some(row) = rows.fifo_row_mut(slot).map(&links) else {
                assert!(self.first != Some(slot), "missing FIFO head row");
                return false;
            };
            if row.owner().is_some() {
                return false;
            }
            assert!(
                self.first.is_none() && self.len == 0 && row.next.is_none(),
                "inconsistent empty FIFO or detached row"
            );
            row.previous = Some(slot);
            row.owner = self.owner;
            self.first = Some(slot);
        }
        self.last = Some(slot);
        self.len += 1;
        true
    }

    /// Unlink a present slot if it is queued here, without removing the row.
    /// Returns false for a vacant slot or one linked to another queue.
    ///
    /// # Panics
    /// Panics if the queue's linked rows disagree with the supplied table or
    /// link field. The owner must not remove rows before unlinking them.
    pub fn remove<R: SlotRows + ?Sized>(
        &mut self,
        rows: &mut R,
        slot: PackedSlot,
        links: impl Fn(&mut R::Row) -> &mut SlotLinks<K>,
    ) -> bool {
        let Some(row) = rows.fifo_row_mut(slot).map(&links) else {
            assert!(
                self.first != Some(slot) && self.last != Some(slot),
                "missing FIFO endpoint row"
            );
            return false;
        };
        let next = row.next;
        let Some(previous) = row.previous else {
            assert!(
                next.is_none() && self.first != Some(slot) && self.last != Some(slot),
                "inconsistent detached FIFO row"
            );
            return true;
        };
        if row.owner != self.owner {
            return false;
        }
        let before = (previous != slot).then_some(previous);
        assert!(
            self.len > 0
                && (self.first == Some(slot)) == before.is_none()
                && (self.last == Some(slot)) == next.is_none(),
            "inconsistent FIFO endpoints"
        );
        let (row, predecessor, successor) = match (before, next) {
            (Some(before), Some(after)) => {
                let [row, predecessor, successor] =
                    linked_rows(rows, [slot, before, after], &links);
                (row, Some(predecessor), Some(successor))
            }
            (Some(neighbor), None) | (None, Some(neighbor)) => {
                let [row, neighbor] = linked_rows(rows, [slot, neighbor], &links);
                if before.is_some() {
                    (row, Some(neighbor), None)
                } else {
                    (row, None, Some(neighbor))
                }
            }
            (None, None) => {
                assert_eq!(self.len, 1, "inconsistent singleton FIFO length");
                row.previous = None;
                self.first = None;
                self.last = None;
                self.len = 0;
                return true;
            }
        };
        assert!(
            self.len > 1
                && predecessor.as_ref().is_none_or(|row| {
                    row.owner() == Some(self.owner) && row.next == Some(slot)
                })
                && successor.as_ref().is_none_or(|row| {
                    row.owner() == Some(self.owner) && row.previous == Some(slot)
                }),
            "inconsistent neighboring FIFO links"
        );
        row.previous = None;
        row.next = None;
        if let Some(predecessor) = predecessor {
            predecessor.next = next;
        } else {
            self.first = next;
        }
        if let Some(successor) = successor {
            successor.previous = before.or(next);
        } else {
            self.last = before;
        }
        self.len -= 1;
        true
    }

    /// Unlink and return the first queued slot.
    ///
    /// # Panics
    /// Panics if the queue's linked rows disagree with the supplied table or
    /// link field before any change to those links.
    pub fn pop<R: SlotRows + ?Sized>(
        &mut self,
        rows: &mut R,
        links: impl Fn(&mut R::Row) -> &mut SlotLinks<K>,
    ) -> Option<PackedSlot> {
        let slot = self.first?;
        assert!(
            self.remove(rows, slot, links),
            "FIFO head belongs to another queue"
        );
        Some(slot)
    }
}

#[expect(
    clippy::expect_used,
    reason = "The owner must keep linked rows live and distinct; validate before editing neighbors"
)]
fn linked_rows<'a, R: SlotRows + ?Sized, K, const N: usize>(
    rows: &'a mut R,
    slots: [PackedSlot; N],
    links: &impl Fn(&mut R::Row) -> &mut SlotLinks<K>,
) -> [&'a mut SlotLinks<K>; N] {
    rows.fifo_rows_mut(slots)
        .expect("missing or repeated linked FIFO row")
        .map(links)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use gnunet_types::Error;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[derive(Default)]
    struct Row {
        ready: SlotLinks,
        retire: SlotLinks,
    }

    #[test]
    fn unlinking_before_packed_slot_reuse_preserves_order() -> Result<(), Error> {
        let mut rows = PackedSlots::new(3)?;
        let first = rows.reserve_entry()?.insert(Row::default());
        let middle = rows.reserve_entry()?.insert(Row::default());
        let last = rows.reserve_entry()?.insert(Row::default());
        let mut ready = SlotFifo::default();
        let mut retire = SlotFifo::default();
        for slot in [first, middle, last, middle] {
            ready.schedule(&mut rows, slot, |row| &mut row.ready);
        }
        retire.schedule(&mut rows, last, |row| &mut row.retire);
        retire.schedule(&mut rows, first, |row| &mut row.retire);
        ready.remove(&mut rows, middle, |row| &mut row.ready);
        assert!(rows.remove(middle).is_some());
        let reused = rows.reserve_entry()?.insert(Row::default());
        assert_eq!(reused, middle);
        ready.schedule(&mut rows, reused, |row| &mut row.ready);
        assert_eq!(ready.len(), 3);
        for slot in [first, last, reused] {
            assert_eq!(ready.pop(&mut rows, |row| &mut row.ready), Some(slot));
        }
        assert!(ready.is_empty());
        assert_eq!(retire.pop(&mut rows, |row| &mut row.retire), Some(last));
        assert_eq!(retire.pop(&mut rows, |row| &mut row.retire), Some(first));
        assert!(retire.is_empty());
        Ok(())
    }

    #[test]
    fn foreign_members_cannot_be_appended_or_unlinked() -> Result<(), Error> {
        let mut rows = PackedSlots::new(4)?;
        let mut a = SlotFifo::new(1u8);
        let mut b = SlotFifo::new(2u8);
        let first = rows.reserve_entry()?.insert(SlotLinks::default());
        let middle = rows.reserve_entry()?.insert(SlotLinks::default());
        let last = rows.reserve_entry()?.insert(SlotLinks::default());
        let other = rows.reserve_entry()?.insert(SlotLinks::default());

        assert!(a.schedule(&mut rows, first, |row| row));
        assert!(!b.schedule(&mut rows, first, |row| row));
        assert!(!b.remove(&mut rows, first, |row| row));
        assert!(b.is_empty());
        assert!(b.schedule(&mut rows, other, |row| row));
        assert!(a.schedule(&mut rows, middle, |row| row));
        assert!(a.schedule(&mut rows, last, |row| row));
        assert!(!b.schedule(&mut rows, middle, |row| row));
        assert!(!b.remove(&mut rows, middle, |row| row));

        assert!(a.remove(&mut rows, middle, |row| row));
        assert!(b.schedule(&mut rows, middle, |row| row));
        assert_eq!(a.pop(&mut rows, |row| row), Some(first));
        assert_eq!(a.pop(&mut rows, |row| row), Some(last));
        assert_eq!(b.pop(&mut rows, |row| row), Some(other));
        assert_eq!(b.pop(&mut rows, |row| row), Some(middle));
        assert!(a.is_empty() && b.is_empty());
        Ok(())
    }

    #[test]
    fn a_vacant_slot_leaves_a_live_fifo_unchanged() -> Result<(), Error> {
        let mut slots = PackedSlots::new(3)?;
        let first = slots.reserve_entry()?.insert(SlotLinks::<()>::default());
        let vacant = slots.reserve_entry()?.slot();
        let mut fifo = SlotFifo::default();
        assert!(fifo.schedule(&mut slots, first, |links| links));
        assert!(!fifo.schedule(&mut slots, vacant, |links| links));
        assert!(!fifo.remove(&mut slots, vacant, |links| links));
        assert_eq!(fifo.pop(&mut slots, |links| links), Some(first));
        assert!(fifo.is_empty());
        Ok(())
    }

    #[test]
    fn an_unavailable_linked_row_refuses_an_edit_before_mutating() -> Result<(), Error> {
        let first = PackedSlot::from_offset(0).ok_or(Error::Capacity)?;
        let last = PackedSlot::from_offset(1).ok_or(Error::Capacity)?;
        let mut fifo = SlotFifo::default();
        let mut rows: [SlotLinks; 2] = Default::default();
        assert!(fifo.schedule(&mut rows[..], last, |links| links));

        let missing_tail = catch_unwind(AssertUnwindSafe(|| {
            fifo.schedule(&mut rows[..1], first, |links| links)
        }));
        assert!(missing_tail.is_err());
        assert_eq!(
            (fifo.front(), fifo.back(), fifo.len()),
            (Some(last), Some(last), 1)
        );
        assert!(rows[0].previous.is_none());
        assert!(fifo.schedule(&mut rows[..], first, |links| links));
        assert_eq!(fifo.pop(&mut rows[..], |links| links), Some(last));
        assert!(fifo.schedule(&mut rows[..], last, |links| links));

        let missing_successor =
            catch_unwind(AssertUnwindSafe(|| fifo.pop(&mut rows[..1], |links| links)));
        assert!(missing_successor.is_err());
        assert_eq!(fifo.len(), 2);
        assert_eq!(fifo.pop(&mut rows[..], |links| links), Some(first));
        assert_eq!(fifo.pop(&mut rows[..], |links| links), Some(last));
        assert!(fifo.is_empty());
        Ok(())
    }
}
