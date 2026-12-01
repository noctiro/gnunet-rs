//! Original work in admission order, with a separate index for native expiry.
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::{
    iter::successors,
    num::NonZeroU32,
    ops::{Deref, DerefMut, Index},
};
use tokio::time::Instant;

pub(super) trait NativeDeadline {
    fn hard(&self) -> Instant;
}

#[derive(Clone, Copy)]
pub(super) struct Id(NonZeroU32);

impl Id {
    #[expect(clippy::expect_used, reason = "queue capacity bounds every slot index")]
    fn at(index: usize) -> Self {
        Self(NonZeroU32::new(index as u32 + 1).expect("one-based slot index"))
    }

    fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

struct Slot<T> {
    value: Option<T>,
    previous: Option<Id>,
    next: Option<Id>,
    timer: Cell,
}

pub(super) struct Queue<T> {
    rows: Vec<Slot<T>>,
    limit: usize,
    len: usize,
    first: Option<Id>,
    last: Option<Id>,
    free: Option<Id>,
    deadlines: Heap,
}

impl<T: NativeDeadline> Queue<T> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        u32::try_from(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            rows: Vec::new(),
            limit,
            len: 0,
            first: None,
            last: None,
            free: None,
            deadlines: Heap::default(),
        })
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) const fn front(&self) -> Option<Id> {
        self.first
    }

    pub(super) fn next(&self, id: Id) -> Option<Id> {
        self.rows[id.index()].next
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &T> {
        successors(self.front(), |&id| self.next(id)).map(|id| &self[id])
    }

    pub(super) fn reserve(&mut self) -> Result<Vacancy<'_, T>, Error> {
        if self.len == self.limit {
            return Err(Error::Capacity);
        }
        let used = self.rows.len();
        if self.free.is_none() && used == self.rows.capacity() {
            self.rows
                .try_reserve_exact(used.max(1).min(self.limit - used))
                .map_err(|_| Error::Capacity)?;
        }
        Ok(Vacancy(self))
    }

    pub(super) fn earliest(&self) -> Option<(Instant, Id)> {
        let id = Id::at(self.deadlines.first(&self.rows, |slot| &slot.timer)?);
        Some((self[id].hard(), id))
    }

    pub(super) fn edit(&mut self, id: Id) -> Edit<'_, T> {
        let hard = self[id].hard();
        Edit {
            queue: self,
            id,
            hard,
        }
    }

    pub(super) fn pop_back(&mut self) -> Option<T> {
        Some(self.remove(self.last?))
    }

    #[expect(
        clippy::expect_used,
        reason = "only a live order/index handle may remove a row"
    )]
    pub(super) fn remove(&mut self, id: Id) -> T {
        let row = &mut self.rows[id.index()];
        let original = row.value.take().expect("live original TCP operation");
        let (previous, next) = (row.previous.take(), row.next);
        row.next = self.free;
        if let Some(previous) = previous {
            self.rows[previous.index()].next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            self.rows[next.index()].previous = previous;
        } else {
            self.last = previous;
        }
        self.free = Some(id);
        self.len -= 1;
        self.update(id);
        original
    }

    fn update(&mut self, id: Id) {
        self.deadlines.update(
            &mut self.rows,
            id.index(),
            |slot| &mut slot.timer,
            |slot, _| slot.value.as_ref().map(NativeDeadline::hard),
        );
    }
}

impl<T> Index<Id> for Queue<T> {
    type Output = T;

    #[expect(clippy::expect_used, reason = "the order and heap name only live rows")]
    fn index(&self, id: Id) -> &Self::Output {
        self.rows[id.index()]
            .value
            .as_ref()
            .expect("live original TCP operation")
    }
}

pub(super) struct Vacancy<'q, T>(&'q mut Queue<T>);

impl<T: NativeDeadline> Vacancy<'_, T> {
    pub(super) fn insert(self, value: T) {
        let queue = self.0;
        let id = if let Some(id) = queue.free {
            let slot = &mut queue.rows[id.index()];
            queue.free = slot.next.take();
            slot.previous = queue.last;
            slot.value = Some(value);
            id
        } else {
            let id = Id::at(queue.rows.len());
            queue.rows.push(Slot {
                value: Some(value),
                previous: queue.last,
                next: None,
                timer: Cell::EMPTY,
            });
            id
        };
        if let Some(last) = queue.last {
            queue.rows[last.index()].next = Some(id);
        } else {
            queue.first = Some(id);
        }
        queue.last = Some(id);
        queue.len += 1;
        queue.update(id);
    }
}

pub(super) struct Edit<'q, T: NativeDeadline> {
    queue: &'q mut Queue<T>,
    id: Id,
    hard: Instant,
}

impl<T: NativeDeadline> Deref for Edit<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.queue[self.id]
    }
}

impl<T: NativeDeadline> DerefMut for Edit<'_, T> {
    #[expect(clippy::expect_used, reason = "an edit owns a live slot borrow")]
    fn deref_mut(&mut self) -> &mut T {
        self.queue.rows[self.id.index()]
            .value
            .as_mut()
            .expect("live original TCP operation")
    }
}

impl<T: NativeDeadline> Drop for Edit<'_, T> {
    fn drop(&mut self) {
        if self.queue[self.id].hard() != self.hard {
            self.queue.update(self.id);
        }
    }
}
