//! Original work in admission order, with a separate index for native expiry.

use gnunet_resources::{PackedEntry, PackedSlot, PackedSlotHeap, PackedSlots, SlotFifo, SlotLinks};
use gnunet_types::Error;
use std::{iter::from_fn, task::Poll};
use tokio::time::Instant;

// Keep space for one operation on the common path after draining.
const WARM_ROWS: usize = 1;

pub(super) trait NativeDeadline {
    fn hard(&self) -> Instant;
}

struct Row<T> {
    value: T,
    links: SlotLinks,
}

impl<T> Row<T> {
    fn links(&mut self) -> &mut SlotLinks {
        &mut self.links
    }
}

impl<T: NativeDeadline> Row<T> {
    fn deadline(&self) -> Option<Instant> {
        Some(self.value.hard())
    }
}

pub(super) struct Queue<T> {
    rows: PackedSlots<Row<T>>,
    order: SlotFifo,
    deadlines: PackedSlotHeap,
}

impl<T: NativeDeadline> Queue<T> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            order: SlotFifo::default(),
            deadlines: PackedSlotHeap::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        let mut next = self.order.front();
        from_fn(move || {
            let row = self.row(next?);
            next = row.links.next();
            Some(&row.value)
        })
    }

    pub(super) fn walk(&mut self) -> Walk<'_, T> {
        Walk {
            next: self.order.front(),
            queue: self,
        }
    }

    pub(super) fn reserve(&mut self) -> Result<Vacancy<'_, T>, Error> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry_with_floor(WARM_ROWS)?;
        self.deadlines.reserve(entry.slot(), limit)?;
        Ok(Vacancy {
            entry,
            order: &mut self.order,
            deadlines: &mut self.deadlines,
        })
    }

    pub(super) fn earliest(&mut self) -> Option<(Instant, Occupied<'_, T>)> {
        let (at, slot) = self.deadlines.first(&self.rows, Row::deadline)?;
        Some((at, Occupied { queue: self, slot }))
    }

    #[expect(
        clippy::expect_used,
        reason = "only this queue's intrusive order or occupied entry supplies the slot"
    )]
    fn edit_and_next<R>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut T) -> R,
    ) -> (R, Option<PackedSlot>) {
        let mut reindex = Reindex {
            queue: self,
            slot,
            before: None,
        };
        let row = reindex
            .queue
            .rows
            .get_mut(slot)
            .expect("live TCP reversal row");
        reindex.before = Some(row.value.hard());
        let next = row.links.next();
        let result = edit(&mut row.value);
        let after = row.value.hard();
        reindex.finish(after);
        (result, next)
    }

    pub(super) fn poll<R>(
        &mut self,
        mut poll: impl FnMut(&mut T) -> Poll<R>,
    ) -> Option<(Occupied<'_, T>, R)> {
        let mut next = self.order.front();
        while let Some(slot) = next {
            let (result, successor) = self.edit_and_next(slot, &mut poll);
            if let Poll::Ready(result) = result {
                return Some((Occupied { queue: self, slot }, result));
            }
            next = successor;
        }
        None
    }

    pub(super) fn pop_front(&mut self) -> Option<T> {
        Some(self.remove(self.order.front()?))
    }

    pub(super) fn pop_back(&mut self) -> Option<T> {
        Some(self.remove(self.order.back()?))
    }

    #[expect(
        clippy::expect_used,
        reason = "only this queue's intrusive order or occupied entry supplies the slot"
    )]
    fn remove(&mut self, slot: PackedSlot) -> T {
        self.order.remove(&mut self.rows, slot, Row::links);
        let original = self
            .rows
            .remove_retaining_capacity(slot, WARM_ROWS)
            .expect("live TCP reversal row");
        self.deadlines.remove(&self.rows, slot, Row::deadline);
        self.rows.reclaim_sparse_capacity_above(WARM_ROWS);
        original.value
    }
}

impl<T> Queue<T> {
    #[expect(clippy::expect_used, reason = "the order and heap name only live rows")]
    fn row(&self, slot: PackedSlot) -> &Row<T> {
        self.rows.get(slot).expect("live TCP reversal row")
    }
}

/// Traverse admission order; an entry cannot outlive the walk's current turn.
pub(super) struct Walk<'q, T> {
    queue: &'q mut Queue<T>,
    next: Option<PackedSlot>,
}

impl<T> Walk<'_, T> {
    pub(super) fn next(&mut self) -> Option<Occupied<'_, T>> {
        let slot = self.next?;
        self.next = self.queue.row(slot).links.next();
        Some(Occupied {
            queue: self.queue,
            slot,
        })
    }
}

/// Exclusive access to an admitted row and its original indexes.
pub(super) struct Occupied<'q, T> {
    queue: &'q mut Queue<T>,
    slot: PackedSlot,
}

impl<T: NativeDeadline> Occupied<'_, T> {
    pub(super) fn value(&self) -> &T {
        &self.queue.row(self.slot).value
    }

    pub(super) fn edit<R>(self, edit: impl FnOnce(&mut T) -> R) -> R {
        self.queue.edit_and_next(self.slot, edit).0
    }

    pub(super) fn remove(self) -> T {
        self.queue.remove(self.slot)
    }
}

pub(super) struct Vacancy<'q, T> {
    entry: PackedEntry<'q, Row<T>>,
    order: &'q mut SlotFifo,
    deadlines: &'q mut PackedSlotHeap,
}

impl<T: NativeDeadline> Vacancy<'_, T> {
    pub(super) fn insert(self, value: T) {
        let (id, rows) = self.entry.insert_with_table(Row {
            value,
            links: SlotLinks::default(),
        });
        self.order.schedule(rows, id, Row::links);
        self.deadlines.update(rows, id, Row::deadline);
    }
}

struct Reindex<'q, T: NativeDeadline> {
    queue: &'q mut Queue<T>,
    slot: PackedSlot,
    before: Option<Instant>,
}

impl<T: NativeDeadline> Reindex<'_, T> {
    fn finish(&mut self, after: Instant) {
        if self.before.take().is_some_and(|before| before != after) {
            self.queue
                .deadlines
                .update(&self.queue.rows, self.slot, Row::deadline);
        }
    }
}

impl<T: NativeDeadline> Drop for Reindex<'_, T> {
    fn drop(&mut self) {
        // If the callback unwound, recover the key from the still-owned row.
        if self.before.is_some() {
            self.finish(self.queue.row(self.slot).value.hard());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Operation(u8, Instant);

    impl NativeDeadline for Operation {
        fn hard(&self) -> Instant {
            self.1
        }
    }

    #[test]
    fn packed_removal_preserves_order_and_keeps_the_remaining_deadlines_live() -> Result<(), Error>
    {
        let mut queue = Queue::new(8)?;
        let first = Instant::now();
        let later = first + Duration::from_secs(1);
        for number in 0..8 {
            queue
                .reserve()?
                .insert(Operation(number, if number == 0 { first } else { later }));
        }
        assert!(matches!(queue.reserve(), Err(Error::Capacity)));

        {
            let mut walk = queue.walk();
            for number in 0..7 {
                let entry = walk.next().ok_or(Error::NotReady)?;
                assert_eq!(entry.remove().0, number);
            }
        }
        assert_eq!(
            queue.earliest().map(|(at, entry)| (at, entry.value().0)),
            Some((later, 7))
        );

        let replacement_slot = queue.reserve()?.entry.slot();
        assert_eq!(queue.len(), 1);
        let admitted = queue.reserve()?;
        assert_eq!(admitted.entry.slot(), replacement_slot);
        admitted.insert(Operation(8, first));

        assert!(queue.iter().map(|row| row.0).eq([7, 8]));
        let replacement_deadline = later + Duration::from_secs(1);
        let (at, replacement) = queue.earliest().ok_or(Error::NotReady)?;
        assert_eq!((at, replacement.value().0), (first, 8));
        replacement.edit(|row| row.1 = replacement_deadline);
        assert_eq!(
            queue.earliest().map(|(at, entry)| (at, entry.value().0)),
            Some((later, 7))
        );

        let (entry, progress) = queue
            .poll(|row| {
                if row.0 == 7 {
                    row.1 = replacement_deadline + Duration::from_secs(1);
                    Poll::Pending
                } else {
                    Poll::Ready(row.0)
                }
            })
            .ok_or(Error::NotReady)?;
        assert_eq!((progress, entry.value().0), (8, 8));
        assert_eq!(
            queue.earliest().map(|(at, entry)| (at, entry.value().0)),
            Some((replacement_deadline, 8))
        );
        assert_eq!(queue.pop_back().map(|row| row.0), Some(8));
        assert_eq!(queue.pop_back().map(|row| row.0), Some(7));
        assert!(queue.is_empty());
        assert!(queue.earliest().is_none());
        Ok(())
    }
}
