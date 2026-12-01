//! Two indexed orders over the original request slots.

use super::{Phase, Slot};
use gnunet_types::{
    MonoInstant,
    slot_heap::{Cell, Heap},
};

/// Ready sends precede new retry attempts, regardless of the order in which
/// the original bind operations finish.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Work {
    Send(u64),
    Retry(MonoInstant, u64),
}

#[derive(Default)]
pub(super) struct Ranks {
    work: Cell,
    wake: Cell,
}

#[derive(Default)]
pub(super) struct Schedule {
    work: Heap,
    wake: Heap,
}

impl Schedule {
    pub(super) fn first<Q>(&self, slots: &[Slot<Q>]) -> Option<(usize, Work)> {
        let index = self.work.first(slots, |slot| &slot.ranks.work)?;
        Some((index, work_key(&slots[index], index)?))
    }

    pub(super) fn next_wakeup<Q>(&self, slots: &[Slot<Q>]) -> Option<MonoInstant> {
        let index = self.wake.first(slots, |slot| &slot.ranks.wake)?;
        wake_key(&slots[index], index)
    }

    pub(super) fn update<Q>(&mut self, slots: &mut [Slot<Q>], index: usize) {
        self.work
            .update(slots, index, |slot| &mut slot.ranks.work, work_key);
        self.wake
            .update(slots, index, |slot| &mut slot.ranks.wake, wake_key);
    }
}

fn work_key<Q>(slot: &Slot<Q>, _: usize) -> Option<Work> {
    let request = slot.request.as_ref()?;
    match request.pending {
        Some(pending) => (pending.phase == Phase::Ready).then_some(Work::Send(request.order)),
        None => request
            .retry_at
            .filter(|at| at.0 != u64::MAX)
            .map(|at| Work::Retry(at, request.order)),
    }
}

fn wake_key<Q>(slot: &Slot<Q>, _: usize) -> Option<MonoInstant> {
    let request = slot.request.as_ref()?;
    match request.pending {
        Some(pending) => (pending.phase == Phase::Ready).then_some(pending.at),
        None => request.retry_at,
    }
}
