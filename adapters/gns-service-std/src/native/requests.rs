//! Bounded native request storage and exact indexes of its live deadlines.

use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::{collections::HashMap, marker::PhantomData};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Queue {
    Active,
    Retiring,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Deadline {
    pub(super) queue: Queue,
    pub(super) at: Instant,
}

pub(super) trait Request {
    type Id: Copy + Eq;

    fn id(&self) -> Self::Id;
    fn serial(id: Self::Id) -> u64;
    fn deadline(&self) -> Option<Deadline>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Token<I> {
    slot: PackedSlot,
    serial: u64,
    kind: PhantomData<fn() -> I>,
}

pub(super) struct Requests<R> {
    rows: PackedSlots<R>,
    by_id: HashMap<u64, PackedSlot>,
    ranks: Vec<[Cell; 2]>,
    deadlines: [Heap; 2],
}

impl<R: Request> Requests<R> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_id: HashMap::new(),
            ranks: Vec::new(),
            deadlines: Default::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn admit<E: From<Error>>(
        &mut self,
        start: impl FnOnce() -> Result<R, E>,
    ) -> Result<Token<R::Id>, E> {
        if self.rows.is_full() {
            return Err(Error::WouldBlock.into());
        }
        // Reserve the owner and every index before admitting native work.
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        let additional = slot.after().saturating_sub(self.ranks.len());
        try_reserve_bounded(&mut self.ranks, limit, additional)?;
        if additional != 0 {
            self.ranks.resize(slot.after(), [Cell::EMPTY; 2]);
        }
        self.by_id.try_reserve(1).map_err(|_| Error::Capacity)?;
        let row = start()?;
        let token = Self::token(slot, &row);
        let deadline = row.deadline();
        entry.insert(row);
        // One upstream client owns this table and never reuses an original ID.
        let old = self.by_id.insert(token.serial, slot);
        debug_assert!(old.is_none());
        self.reindex(slot, None, deadline);
        Ok(token)
    }

    fn token(slot: PackedSlot, row: &R) -> Token<R::Id> {
        Token {
            slot,
            serial: R::serial(row.id()),
            kind: PhantomData,
        }
    }

    pub(super) fn find(&self, id: R::Id) -> Option<Token<R::Id>> {
        let serial = R::serial(id);
        let slot = *self.by_id.get(&serial)?;
        // The integer is only an index key; match the original scoped token.
        (self.rows.get(slot)?.id() == id).then_some(Token {
            slot,
            serial,
            kind: PhantomData,
        })
    }

    pub(super) fn change<T>(
        &mut self,
        token: Token<R::Id>,
        change: impl FnOnce(&mut R) -> T,
    ) -> Result<T, Error> {
        let row = self
            .rows
            .get_mut(token.slot)
            .filter(|row| R::serial(row.id()) == token.serial)
            .ok_or(Error::Stale)?;
        let before = row.deadline();
        let value = change(row);
        let after = row.deadline();
        self.reindex(token.slot, before, after);
        Ok(value)
    }

    pub(super) fn remove(&mut self, token: Token<R::Id>) -> Result<R, Error> {
        if !self
            .rows
            .get(token.slot)
            .is_some_and(|row| R::serial(row.id()) == token.serial)
        {
            return Err(Error::Stale);
        }
        let row = self
            .rows
            .remove_retaining_initial_capacity(token.slot)
            .ok_or(Error::Stale)?;
        self.by_id.remove(&token.serial);
        self.reindex(token.slot, row.deadline(), None);
        self.ranks.truncate(self.rows.extent());
        reclaim_sparse(&mut self.ranks);
        self.rows.reclaim_sparse_capacity();
        let len = self.rows.len();
        let capacity = self.by_id.capacity();
        if capacity > 7 && len <= capacity / 4 {
            self.by_id.shrink_to((len * 2).max(4));
        }
        Ok(row)
    }

    pub(super) fn first(&self, queue: Queue) -> Option<(Instant, Token<R::Id>)> {
        let index = queue as usize;
        let slot =
            PackedSlot::from_offset(self.deadlines[index].first(&self.ranks, |r| &r[index])?)?;
        let row = self.rows.get(slot)?;
        Some((row.deadline()?.at, Self::token(slot, row)))
    }

    fn reindex(&mut self, slot: PackedSlot, before: Option<Deadline>, after: Option<Deadline>) {
        if before == after {
            return;
        }
        if let Some(old) = before
            && after.is_none_or(|new| new.queue != old.queue)
        {
            self.update_queue(slot, old.queue);
        }
        if let Some(new) = after {
            self.update_queue(slot, new.queue);
        }
    }

    fn update_queue(&mut self, slot: PackedSlot, queue: Queue) {
        let index = queue as usize;
        self.deadlines[index].update(
            &mut self.ranks,
            slot.offset(),
            |r| &mut r[index],
            |_, i| {
                self.rows
                    .get(PackedSlot::from_offset(i)?)?
                    .deadline()
                    .filter(|d| d.queue == queue)
                    .map(|d| d.at)
            },
        );
    }

    pub(super) fn for_each(&mut self, mut update: impl FnMut(&mut R)) {
        for i in 0..self.rows.len() {
            if let Some((slot, row)) = self.rows.at_mut(i) {
                let before = row.deadline();
                update(row);
                let after = row.deadline();
                self.reindex(slot, before, after);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Deadline, Error, Instant, Queue, Request, Requests};
    use std::time::Duration;

    struct Row {
        id: (u64, u64),
        deadline: Option<Deadline>,
    }

    impl Request for Row {
        type Id = (u64, u64);

        fn id(&self) -> Self::Id {
            self.id
        }

        fn serial(id: Self::Id) -> u64 {
            id.1
        }

        fn deadline(&self) -> Option<Deadline> {
            self.deadline
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check routing, slot reuse and both live deadline queues"
    )]
    fn retirement_does_not_detach_later_deadlines_or_reuse_identity() -> Result<(), Error> {
        let early = Instant::now();
        let late = early + Duration::from_secs(10);
        let admit = |serial, at| {
            Ok::<_, Error>(Row {
                id: (1, serial),
                deadline: Some(Deadline {
                    queue: Queue::Active,
                    at,
                }),
            })
        };
        let mut rows = Requests::new(3)?;
        let first = rows.admit(|| admit(1, late))?;
        let second = rows.admit(|| admit(2, early))?;
        let third = rows.admit(|| admit(3, late))?;
        assert!(
            rows.admit(|| admit(4, early))
                .is_err_and(|error| error == Error::WouldBlock)
        );
        assert!(
            rows.find((2, 2)).is_none(),
            "an equal serial in another domain cannot route"
        );
        assert!(rows.first(Queue::Active) == Some((early, second)));
        rows.change(second, |row| {
            row.deadline = Some(Deadline {
                queue: Queue::Retiring,
                at: early,
            });
        })?;
        assert!(rows.first(Queue::Active) == Some((late, first)));
        assert!(rows.first(Queue::Retiring) == Some((early, second)));
        assert_eq!(rows.remove(second)?.id, (1, 2));

        let fresh = rows.admit(|| admit(4, early))?;
        assert!(
            rows.change(second, |_| ())
                .is_err_and(|error| error == Error::Stale)
        );
        assert!(rows.find((1, 4)) == Some(fresh));
        assert!(rows.find((1, 3)) == Some(third));
        assert!(rows.first(Queue::Active) == Some((early, fresh)));
        assert!(rows.first(Queue::Retiring).is_none());
        Ok(())
    }
}
