//! Host metadata indexed by the resolver's original query slot.

use super::task::TaskSlot;
use crate::Bounds;
use crate::expiry_checkpoint::WakeCutoff;
use gnunet_gns::{EffectId, Failure, QueryId};
use gnunet_resources::{
    PackedSlot, SlotFifo, SlotLinks, reclaim_sparse, try_reserve_bounded, validate_array_capacity,
};
use gnunet_types::{
    AbsoluteTime, Error,
    slot_heap::{Cell, Heap},
};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(super) struct GuardFailure<'a> {
    pub(super) effect: EffectId<'a>,
    pub(super) reason: Error,
    pub(super) spent: u32,
}

#[derive(Clone, Copy)]
pub(super) enum Completion {
    Resolved,
    Failed(Failure),
}

#[derive(Clone, Copy)]
pub(super) enum Resume {
    Result,
    CachePut,
}

#[derive(Clone, Copy)]
pub(super) struct CheckpointWait {
    pub(super) revision: u64,
    pub(super) resume: Resume,
}

enum Progress<'a> {
    Pending,
    // A guard fails without a canonical sample; retain its exact receipt.
    GuardFailed(GuardFailure<'a>),
    Checkpoint(CheckpointWait),
    Ready {
        completion: Completion,
        announced: bool,
    },
}

pub(super) struct Entry<'a> {
    pub(super) query: QueryId<'a>,
    pub(super) bounds: Bounds,
    task: Option<TaskSlot>,
    progress: Progress<'a>,
}

impl Entry<'_> {
    pub(super) fn task(&self) -> Option<TaskSlot> {
        self.task
    }

    pub(super) fn is_complete(&self) -> bool {
        matches!(self.progress, Progress::Ready { .. })
    }

    pub(super) fn is_resolved(&self) -> bool {
        self.is_complete()
            || self
                .checkpoint()
                .is_some_and(|wait| matches!(wait.resume, Resume::Result))
    }

    pub(super) fn checkpoint(&self) -> Option<CheckpointWait> {
        match self.progress {
            Progress::Checkpoint(wait) => Some(wait),
            _ => None,
        }
    }

    pub(super) fn completion(&self) -> Option<Completion> {
        match self.progress {
            Progress::Ready { completion, .. } if self.task.is_none() => Some(completion),
            _ => None,
        }
    }

    fn needs_preparation(&self) -> bool {
        match self.progress {
            Progress::Pending
            | Progress::Ready {
                announced: false, ..
            } => self.task.is_none(),
            Progress::GuardFailed(_) => true,
            Progress::Checkpoint(_)
            | Progress::Ready {
                announced: true, ..
            } => false,
        }
    }
}

#[derive(Default)]
struct Slot<'a> {
    entry: Option<Entry<'a>>,
    native: Cell,
    canonical: Cell,
    checkpoint: Cell,
    preparation: SlotLinks,
}

impl Slot<'_> {
    fn links(&mut self) -> &mut SlotLinks {
        &mut self.preparation
    }

    fn waiting_revision(&self) -> Option<u64> {
        let entry = self.entry.as_ref()?;
        (entry.task.is_none()).then_some(entry.checkpoint()?.revision)
    }
}

pub(super) struct Table<'a> {
    slots: Vec<Slot<'a>>,
    live: usize,
    limit: usize,
    native: Heap,
    canonical: Heap,
    checkpoint: Heap,
    preparation: SlotFifo,
}

impl<'a> Table<'a> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Slot<'a>>(limit)?;
        Ok(Self {
            slots: Vec::new(),
            live: 0,
            limit,
            native: Heap::default(),
            canonical: Heap::default(),
            checkpoint: Heap::default(),
            preparation: SlotFifo::default(),
        })
    }

    pub(super) const fn len(&self) -> usize {
        self.live
    }

    pub(super) fn is_full(&self) -> bool {
        self.live == self.limit
    }

    pub(super) fn extent(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn query_at(&self, index: usize) -> Option<QueryId<'a>> {
        self.slots.get(index)?.entry.as_ref().map(|row| row.query)
    }

    pub(super) fn get(&self, query: QueryId<'_>) -> Result<&Entry<'a>, Error> {
        self.slots
            .get(query.slot().offset())
            .and_then(|slot| slot.entry.as_ref())
            .filter(|row| row.query == query)
            .ok_or(Error::Stale)
    }

    fn get_mut(&mut self, query: QueryId<'_>) -> Result<&mut Entry<'a>, Error> {
        self.slots
            .get_mut(query.slot().offset())
            .and_then(|slot| slot.entry.as_mut())
            .filter(|row| row.query == query)
            .ok_or(Error::Stale)
    }

    pub(super) fn reserve(&mut self, query: QueryId<'a>) -> Result<(), Error> {
        let slot = query.slot();
        if self.query_at(slot.offset()).is_some() {
            return Err(Error::Conflict);
        }
        let additional = slot.after().saturating_sub(self.slots.len());
        try_reserve_bounded(&mut self.slots, self.limit, additional)
    }

    pub(super) fn insert_reserved(&mut self, query: QueryId<'a>, bounds: Bounds) {
        let slot = query.slot();
        if slot.after() > self.slots.len() {
            debug_assert!(slot.after() <= self.slots.capacity());
            self.slots.resize_with(slot.after(), Slot::default);
        }
        let entry = &mut self.slots[slot.offset()].entry;
        debug_assert!(entry.is_none());
        *entry = Some(Entry {
            query,
            bounds,
            task: None,
            progress: Progress::Pending,
        });
        self.live += 1;
        self.update_deadlines(slot.offset());
        self.update_preparation(slot);
    }

    pub(super) fn next_preparation(&mut self) -> Option<QueryId<'a>> {
        let slot = self.preparation.pop(&mut self.slots[..], Slot::links)?;
        self.query_at(slot.offset())
    }

    pub(super) fn retry_preparation(&mut self, query: QueryId<'a>) {
        if self.get(query).is_ok_and(Entry::needs_preparation) {
            self.preparation
                .schedule(&mut self.slots[..], query.slot(), Slot::links);
        }
    }

    fn update_preparation(&mut self, slot: PackedSlot) {
        if self.slots[slot.offset()]
            .entry
            .as_ref()
            .is_some_and(Entry::needs_preparation)
        {
            self.preparation
                .schedule(&mut self.slots[..], slot, Slot::links);
        } else {
            self.preparation
                .remove(&mut self.slots[..], slot, Slot::links);
        }
    }

    pub(super) fn started(&mut self, query: QueryId<'a>, task: TaskSlot) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        debug_assert!(entry.task.is_none() && matches!(entry.progress, Progress::Pending));
        entry.task = Some(task);
        self.update_preparation(query.slot());
        Ok(())
    }

    pub(super) fn retired(
        &mut self,
        query: QueryId<'a>,
        task: TaskSlot,
        ready: WakeCutoff,
    ) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        if entry.task != Some(task) {
            return Err(Error::NotReady);
        }
        entry.task = None;
        self.update_preparation(query.slot());
        if let Some(revision) = self.slots[query.slot().offset()].waiting_revision() {
            if ready.includes(revision) {
                self.preparation
                    .schedule(&mut self.slots[..], query.slot(), Slot::links);
            } else {
                self.update_checkpoint(query.slot().offset(), true);
            }
        }
        Ok(())
    }

    pub(super) fn defer_guard_failure(
        &mut self,
        query: QueryId<'a>,
        failure: GuardFailure<'a>,
    ) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        if matches!(entry.progress, Progress::Pending) {
            entry.progress = Progress::GuardFailed(failure);
            self.update_preparation(query.slot());
        }
        Ok(())
    }

    pub(super) fn take_guard_failure(
        &mut self,
        query: QueryId<'a>,
    ) -> Result<Option<GuardFailure<'a>>, Error> {
        let entry = self.get_mut(query)?;
        let Progress::GuardFailed(failure) = entry.progress else {
            return Ok(None);
        };
        entry.progress = Progress::Pending;
        self.update_preparation(query.slot());
        Ok(Some(failure))
    }

    pub(super) fn announce(&mut self, query: QueryId<'a>) -> Result<bool, Error> {
        let entry = self.get_mut(query)?;
        if let Progress::Ready { announced, .. } = &mut entry.progress
            && entry.task.is_none()
            && !*announced
        {
            *announced = true;
            self.update_preparation(query.slot());
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn complete(
        &mut self,
        query: QueryId<'a>,
        completion: Completion,
    ) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        entry.progress = Progress::Ready {
            completion,
            announced: false,
        };
        self.update_deadlines(query.slot().offset());
        self.update_checkpoint(query.slot().offset(), false);
        self.update_preparation(query.slot());
        Ok(())
    }

    pub(super) fn await_checkpoint(
        &mut self,
        query: QueryId<'a>,
        wait: CheckpointWait,
    ) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        debug_assert!(matches!(entry.progress, Progress::Pending));
        entry.progress = Progress::Checkpoint(wait);
        self.update_checkpoint(query.slot().offset(), true);
        self.update_preparation(query.slot());
        Ok(())
    }

    pub(super) fn resume_cache_put(&mut self, query: QueryId<'a>) -> Result<(), Error> {
        let entry = self.get_mut(query)?;
        debug_assert!(
            entry
                .checkpoint()
                .is_some_and(|wait| matches!(wait.resume, Resume::CachePut))
        );
        entry.progress = Progress::Pending;
        debug_assert!(!self.slots[query.slot().offset()].checkpoint.is_indexed());
        Ok(())
    }

    // Eligibility changes monotonically by revision: a commit advances the
    // cutoff, and a writer failure makes every remaining waiter runnable.
    pub(super) fn schedule_checkpoint_waiters(&mut self, ready: WakeCutoff) {
        while let Some(index) = self.checkpoint.first(&self.slots, |slot| &slot.checkpoint)
            && self.slots[index]
                .waiting_revision()
                .is_some_and(|rev| ready.includes(rev))
            && let Some(slot) = PackedSlot::from_offset(index)
        {
            self.update_checkpoint(index, false);
            self.preparation
                .schedule(&mut self.slots[..], slot, Slot::links);
        }
    }

    fn update_checkpoint(&mut self, index: usize, waiting: bool) {
        self.checkpoint.update(
            &mut self.slots,
            index,
            |slot| &mut slot.checkpoint,
            |slot, offset| {
                if offset == index && !waiting {
                    None
                } else {
                    slot.waiting_revision()
                }
            },
        );
    }

    /// The manager calls this only after consuming the same resolver row.
    pub(super) fn remove_completed(&mut self, query: QueryId<'a>) {
        let offset = query.slot().offset();
        debug_assert!(self.get(query).is_ok_and(|row| row.completion().is_some()));
        self.preparation
            .remove(&mut self.slots[..], query.slot(), Slot::links);
        let slot = &mut self.slots[offset];
        debug_assert!(!slot.native.is_indexed() && !slot.canonical.is_indexed());
        debug_assert!(!slot.checkpoint.is_indexed());
        slot.entry = None;
        self.live -= 1;
        if self.live == 0 {
            self.slots.clear();
        } else {
            while self.slots.last().is_some_and(|row| row.entry.is_none()) {
                self.slots.pop();
            }
        }
    }

    pub(super) fn reclaim(&mut self) {
        reclaim_sparse(&mut self.slots);
    }

    pub(super) fn next_native(&self) -> Option<(QueryId<'a>, Instant)> {
        let index = self.native.first(&self.slots, |slot| &slot.native)?;
        let row = self.slots[index].entry.as_ref()?;
        Some((row.query, row.bounds.hard()))
    }

    pub(super) fn next_canonical(&self) -> Option<(QueryId<'a>, AbsoluteTime)> {
        let index = self.canonical.first(&self.slots, |slot| &slot.canonical)?;
        let row = self.slots[index].entry.as_ref()?;
        Some((row.query, row.bounds.until()))
    }

    fn update_deadlines(&mut self, index: usize) {
        fn pending(row: &Slot<'_>) -> Option<Bounds> {
            row.entry
                .as_ref()
                .filter(|row| !row.is_complete())
                .map(|row| row.bounds)
        }

        self.native.update(
            &mut self.slots,
            index,
            |row| &mut row.native,
            |row, _| pending(row).map(Bounds::hard),
        );
        self.canonical.update(
            &mut self.slots,
            index,
            |row| &mut row.canonical,
            |row, _| pending(row).map(Bounds::until),
        );
    }
}
