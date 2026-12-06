//! Bounded due-time scheduling and managed graph arbitration.
//!
//! This queue owns admission only. It starts no task, socket, timer or worker;
//! the runtime must consume its private actual-run completion before settling a
//! Permit. Removing a running entry is refused and never claims physical cancel.

use crate::FileIdentity;
use gnunet_types::{AbsoluteTime, Error};
use std::{
    collections::{HashMap, VecDeque},
    sync::atomic::{AtomicU64, Ordering},
};

type Key = usize;
static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug)]
enum State {
    Queued(usize),
    Parked,
    Running(u64),
    Vacant(Option<usize>),
}
#[derive(Debug)]
struct Slot {
    key: Key,
    graph: Option<FileIdentity>,
    state: State,
}
#[derive(Debug)]
struct Lane {
    // A started job or the promoted head that has the next turn.
    owner: usize,
    waiting: VecDeque<usize>,
}
#[derive(Clone, Copy, Debug)]
struct Due {
    slot: usize,
    at: AbsoluteTime,
    order: u64,
}
impl Due {
    fn before(self, other: Self) -> bool {
        (self.at, self.order) < (other.at, other.order)
    }
}

/// One runtime admission. Only the queue that issued it may settle this exact
/// generation. It is deliberately not Clone; the native runtime's private
/// completion must retain it through the actual operation and any refusal.
#[derive(Debug)]
pub(crate) struct Permit {
    owner: u64,
    serial: u64,
    key: Key,
}
pub(super) struct Admission<'a> {
    queue: &'a mut Queue,
    slot: usize,
    serial: u64,
    now: AbsoluteTime,
}
impl Admission<'_> {
    pub(super) fn key(&self) -> Key {
        self.queue.slots[self.slot].key
    }

    pub(super) fn start(self) -> Permit {
        let key = self.key();
        let queue = self.queue;
        let due = queue.remove_due(0);
        debug_assert_eq!(due.slot, self.slot);
        if let Some(graph) = queue.slots[self.slot].graph {
            queue.lanes.entry(graph).or_insert_with(|| Lane {
                owner: self.slot,
                waiting: VecDeque::new(),
            });
        }
        queue.slots[self.slot].state = State::Running(self.serial);
        queue.running += 1;
        queue.next_serial = self.serial;
        queue.last_now = Some(self.now);
        Permit {
            owner: queue.owner,
            serial: self.serial,
            key,
        }
    }
}

enum RemoveFrom {
    Due(usize),
    Parked,
}
pub(super) struct Removal<'a> {
    queue: &'a mut Queue,
    slot: usize,
    from: RemoveFrom,
}
impl Removal<'_> {
    pub(super) fn commit(self) {
        let queue = self.queue;
        let graph = queue.slots[self.slot].graph;
        match self.from {
            RemoveFrom::Due(position) => {
                let due = queue.remove_due(position);
                if let Some(graph) = graph
                    && let Some(lane) = queue.lanes.get_mut(&graph)
                    && lane.owner == self.slot
                {
                    if let Some(next) = lane.waiting.pop_front() {
                        lane.owner = next;
                        queue.push_due(Due { slot: next, ..due });
                    } else {
                        queue.lanes.remove(&graph);
                    }
                }
            }
            RemoveFrom::Parked => {
                if let Some(graph) = graph
                    && let Some(lane) = queue.lanes.get_mut(&graph)
                {
                    lane.waiting.retain(|&slot| slot != self.slot);
                }
            }
        }
        queue.unregister(self.slot);
    }
}

/// Follow-up work authorized after an original run settles.
pub(super) struct Resume {
    pub(super) now: AbsoluteTime,
    pub(super) repeat_at: Option<AbsoluteTime>,
}

/// Indexed minimum heap with no abandoned/stale due nodes. Every live queued
/// entry has exactly one heap position. A graph has one owner and a FIFO of
/// due jobs that have no run permit. Parked and running jobs retain their slot.
#[derive(Debug)]
pub(crate) struct Queue {
    owner: u64,
    max_jobs: usize,
    max_running: usize,
    keys: HashMap<Key, usize>,
    slots: Vec<Slot>,
    free: Option<usize>,
    heap: Vec<Due>,
    lanes: HashMap<FileIdentity, Lane>,
    running: usize,
    next_order: u64,
    next_serial: u64,
    last_now: Option<AbsoluteTime>,
}
impl Queue {
    pub(crate) fn new(max_jobs: usize, max_running: usize) -> Result<Self, Error> {
        if max_jobs == 0 || max_running == 0 || max_running > max_jobs {
            return Err(Error::InvalidInput);
        }
        let owner = NEXT_OWNER
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| Error::Overflow)?;
        Ok(Self {
            owner,
            max_jobs,
            max_running,
            keys: HashMap::new(),
            slots: Vec::new(),
            free: None,
            heap: Vec::new(),
            lanes: HashMap::new(),
            running: 0,
            next_order: 0,
            next_serial: 0,
            last_now: None,
        })
    }

    /// Register once. A past due time is immediately eligible at the next poll;
    /// no timestamp is invented for admission or native work.
    pub(super) fn insert(
        &mut self,
        key: Key,
        at: AbsoluteTime,
        graph: Option<FileIdentity>,
    ) -> Result<(), Error> {
        if self.keys.contains_key(&key) {
            return Err(Error::Conflict);
        }
        if self.keys.len() >= self.max_jobs {
            return Err(Error::Capacity);
        }
        let order = self.next_order.checked_add(1).ok_or(Error::Overflow)?;
        self.keys.try_reserve(1).map_err(|_| Error::Capacity)?;
        // Every registered job can return to the heap without allocating.
        self.heap
            .try_reserve(self.keys.len() + 1 - self.heap.len())
            .map_err(|_| Error::Capacity)?;
        if self.free.is_none() {
            self.slots.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        // All fallible preflight precedes logical changes. Enlarged spare
        // allocation on a rejected preflight is not a queued or running job.
        let slot = if let Some(index) = self.free {
            let State::Vacant(next) = self.slots[index].state else {
                return Err(Error::Stale);
            };
            self.free = next;
            self.slots[index].key = key;
            self.slots[index].graph = graph;
            index
        } else {
            let index = self.slots.len();
            self.slots.push(Slot {
                key,
                graph,
                state: State::Vacant(None),
            });
            index
        };
        self.keys.insert(key, slot);
        self.push_due(Due { slot, at, order });
        self.next_order = order;
        Ok(())
    }

    /// Select a due job and reserve its scheduler capacity. A busy graph parks
    /// its due job without issuing a permit. Dropping the selected admission
    /// leaves that job queued while the worker prepares its run.
    pub(super) fn select(&mut self, now: AbsoluteTime) -> Result<Option<Admission<'_>>, Error> {
        if self.last_now.is_some_and(|previous| now < previous) {
            return Err(Error::TimeUncertain);
        }
        while self.running < self.max_running
            && let Some(due) = self.heap.first().copied().filter(|due| due.at <= now)
        {
            let serial = self.next_serial.checked_add(1).ok_or(Error::Overflow)?;
            if let Some(graph) = self.slots[due.slot].graph {
                match self.lanes.get_mut(&graph) {
                    Some(lane) if lane.owner != due.slot => {
                        lane.waiting.try_reserve(1).map_err(|_| Error::Capacity)?;
                        lane.waiting.push_back(due.slot);
                        self.remove_due(0);
                        self.slots[due.slot].state = State::Parked;
                        self.last_now = Some(now);
                        continue;
                    }
                    Some(_) => {}
                    None => self.lanes.try_reserve(1).map_err(|_| Error::Capacity)?,
                }
            }
            return Ok(Some(Admission {
                queue: self,
                slot: due.slot,
                serial,
                now,
            }));
        }
        self.last_now = Some(now);
        Ok(None)
    }

    /// Only an available run slot needs a due timer. With all slots occupied the
    /// actual completion/control wakeup must make progress, avoiding an already
    /// due timer spinning while it cannot admit work.
    pub(crate) fn next_due(&self) -> Option<AbsoluteTime> {
        if self.running >= self.max_running {
            None
        } else {
            self.heap.first().map(|due| due.at)
        }
    }

    /// Settle the original completed run before reporting a follow-up error.
    /// Stopping or exhausted ordering retires its lane without dispatching new
    /// work. A stale permit cannot change either job or graph ownership.
    pub(super) fn finish(&mut self, permit: &Permit, resume: Option<Resume>) -> Result<(), Error> {
        let slot = self.running_slot(permit)?;
        let mut order = self.next_order;
        let mut due = |slot, at| -> Result<Due, Error> {
            order = order.checked_add(1).ok_or(Error::Overflow)?;
            Ok(Due { slot, at, order })
        };
        let graph = self.slots[slot].graph;
        let plan = (|| {
            let Some(resume) = resume else {
                return Ok((None, None));
            };
            let repeat = resume.repeat_at.map(|at| due(slot, at)).transpose()?;
            let wake = graph
                .and_then(|graph| self.lanes.get(&graph))
                .and_then(|lane| lane.waiting.front().copied())
                .map(|next| due(next, resume.now))
                .transpose()?;
            Ok((repeat, wake))
        })();
        self.running -= 1;
        let (repeat, wake) = match plan {
            Ok(plan) => {
                self.next_order = order;
                plan
            }
            Err(error) => {
                self.retire_lane(graph);
                self.unregister(slot);
                return Err(error);
            }
        };
        if let Some(repeat) = repeat {
            self.push_due(repeat);
        } else {
            self.unregister(slot);
        }
        if let Some(wake) = wake {
            if let Some(lane) = graph.and_then(|graph| self.lanes.get_mut(&graph)) {
                let promoted = lane.waiting.pop_front();
                debug_assert_eq!(promoted, Some(wake.slot));
                lane.owner = wake.slot;
            }
            self.push_due(wake);
        } else {
            self.retire_lane(graph);
        }
        Ok(())
    }

    /// Validate suspension before the catalog append. A running entry must
    /// settle through its original completion. Dropping the guard changes nothing.
    pub(super) fn prepare_remove(&mut self, key: Key) -> Result<Option<Removal<'_>>, Error> {
        let Some(&slot) = self.keys.get(&key) else {
            return Ok(None);
        };
        let from = match self.slots[slot].state {
            State::Running(_) => return Err(Error::WouldBlock),
            State::Queued(position) => RemoveFrom::Due(position),
            State::Parked => RemoveFrom::Parked,
            State::Vacant(_) => return Err(Error::Stale),
        };
        Ok(Some(Removal {
            queue: self,
            slot,
            from,
        }))
    }

    fn running_slot(&self, permit: &Permit) -> Result<usize, Error> {
        if permit.owner != self.owner {
            return Err(Error::StaleGeneration);
        }
        let slot = *self.keys.get(&permit.key).ok_or(Error::StaleGeneration)?;
        match self.slots[slot].state {
            State::Running(serial) if serial == permit.serial => Ok(slot),
            _ => Err(Error::StaleGeneration),
        }
    }
    fn unregister(&mut self, slot: usize) {
        self.keys.remove(&self.slots[slot].key);
        self.slots[slot].state = State::Vacant(self.free);
        self.free = Some(slot);
    }
    fn retire_lane(&mut self, graph: Option<FileIdentity>) {
        if let Some(lane) = graph.and_then(|graph| self.lanes.remove(&graph)) {
            for slot in lane.waiting {
                self.unregister(slot);
            }
        }
    }
    fn push_due(&mut self, due: Due) {
        let position = self.heap.len();
        self.slots[due.slot].state = State::Queued(position);
        self.heap.push(due);
        self.sift_up(position);
    }
    fn swap_due(&mut self, left: usize, right: usize) {
        self.heap.swap(left, right);
        self.slots[self.heap[left].slot].state = State::Queued(left);
        self.slots[self.heap[right].slot].state = State::Queued(right);
    }
    fn sift_up(&mut self, mut position: usize) {
        while position > 0 {
            let parent = (position - 1) / 2;
            if !self.heap[position].before(self.heap[parent]) {
                break;
            }
            self.swap_due(position, parent);
            position = parent;
        }
    }
    fn sift_down(&mut self, mut position: usize) {
        loop {
            let Some(left) = position
                .checked_mul(2)
                .and_then(|value| value.checked_add(1))
            else {
                return;
            };
            if left >= self.heap.len() {
                return;
            }
            let right = left + 1;
            let child = if right < self.heap.len() && self.heap[right].before(self.heap[left]) {
                right
            } else {
                left
            };
            if !self.heap[child].before(self.heap[position]) {
                return;
            }
            self.swap_due(position, child);
            position = child;
        }
    }
    fn remove_due(&mut self, position: usize) -> Due {
        let removed = self.heap.swap_remove(position);
        if position < self.heap.len() {
            self.slots[self.heap[position].slot].state = State::Queued(position);
            if position > 0 && self.heap[position].before(self.heap[(position - 1) / 2]) {
                self.sift_up(position);
            } else {
                self.sift_down(position);
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn take(queue: &mut Queue, now: u64) -> Result<Permit, Error> {
        queue
            .select(AbsoluteTime::from_micros(now))?
            .map(Admission::start)
            .ok_or(Error::NotReady)
    }
    fn repeat(now: u64) -> Option<Resume> {
        let at = AbsoluteTime::from_micros(now);
        Some(Resume {
            now: at,
            repeat_at: Some(at),
        })
    }
    fn remove(queue: &mut Queue, key: Key) -> Result<(), Error> {
        queue.prepare_remove(key)?.ok_or(Error::NotFound)?.commit();
        Ok(())
    }
    #[test]
    fn due_fifo_concurrency_and_requeue_share_one_bounded_heap() -> Result<(), Error> {
        let mut queue = Queue::new(3, 2)?;
        queue.insert(1, AbsoluteTime::from_micros(10), None)?;
        queue.insert(2, AbsoluteTime::from_micros(10), None)?;
        queue.insert(3, AbsoluteTime::from_micros(5), None)?;
        assert_eq!(queue.next_due(), Some(AbsoluteTime::from_micros(5)));
        assert!(queue.select(AbsoluteTime::from_micros(4))?.is_none());
        let first = take(&mut queue, 5)?;
        assert_eq!(first.key, 3);
        let second = take(&mut queue, 10)?;
        assert_eq!(second.key, 1);
        assert!(queue.select(AbsoluteTime::from_micros(10))?.is_none());
        assert_eq!(queue.next_due(), None);
        assert_eq!(remove(&mut queue, 1), Err(Error::WouldBlock));
        queue.finish(&first, repeat(10))?;
        let third = take(&mut queue, 10)?;
        assert_eq!(third.key, 2);
        queue.finish(&second, None)?;
        let fourth = take(&mut queue, 10)?;
        assert_eq!(fourth.key, 3);
        queue.finish(&third, None)?;
        queue.finish(&fourth, None)?;
        assert!(queue.keys.is_empty() && queue.heap.is_empty());
        assert_eq!((queue.running, queue.slots.len()), (0, 3));
        Ok(())
    }
    #[test]
    fn foreign_and_old_permits_cannot_settle_reused_task_or_slot() -> Result<(), Error> {
        let mut a = Queue::new(1, 1)?;
        let mut b = Queue::new(1, 1)?;
        a.insert(1, AbsoluteTime::from_micros(1), None)?;
        b.insert(1, AbsoluteTime::from_micros(1), None)?;
        let original = take(&mut a, 1)?;
        let foreign = take(&mut b, 1)?;
        assert_eq!(b.finish(&original, None), Err(Error::StaleGeneration));
        assert_eq!(b.running, 1);
        a.finish(&original, None)?;
        a.insert(1, AbsoluteTime::from_micros(1), None)?;
        let newer = take(&mut a, 1)?;
        assert_eq!(a.finish(&original, None), Err(Error::StaleGeneration));
        assert_eq!(a.running, 1);
        a.finish(&newer, None)?;
        b.finish(&foreign, None)?;
        assert_eq!(a.finish(&newer, None), Err(Error::StaleGeneration));
        Ok(())
    }
    #[test]
    fn capacity_clock_and_exhaustion_refuse_without_losing_live_entries() -> Result<(), Error> {
        assert!(matches!(Queue::new(0, 1), Err(Error::InvalidInput)));
        let mut queue = Queue::new(2, 1)?;
        queue.insert(1, AbsoluteTime::from_micros(5), None)?;
        queue.insert(2, AbsoluteTime::from_micros(6), None)?;
        assert_eq!(
            queue.insert(3, AbsoluteTime::from_micros(1), None),
            Err(Error::Capacity)
        );
        assert_eq!(
            queue.insert(1, AbsoluteTime::from_micros(1), None),
            Err(Error::Conflict)
        );
        assert_eq!(remove(&mut queue, 3), Err(Error::NotFound));
        remove(&mut queue, 1)?;
        assert_eq!(queue.heap.len(), 1);
        queue.insert(3, AbsoluteTime::from_micros(1), None)?;
        assert_eq!(queue.slots.len(), 2);
        queue.next_serial = u64::MAX;
        assert!(matches!(
            queue.select(AbsoluteTime::from_micros(5)),
            Err(Error::Overflow)
        ));
        assert_eq!(queue.last_now, None);
        assert_eq!(queue.heap.len(), 2);
        queue.next_serial = 0;
        let running = take(&mut queue, 5)?;
        assert_eq!(running.key, 3);
        assert!(matches!(
            queue.select(AbsoluteTime::from_micros(4)),
            Err(Error::TimeUncertain)
        ));
        assert_eq!(queue.last_now, Some(AbsoluteTime::from_micros(5)));
        queue.next_order = u64::MAX;
        assert_eq!(queue.finish(&running, repeat(5)), Err(Error::Overflow));
        assert_eq!(queue.running, 0);
        assert_eq!(queue.finish(&running, None), Err(Error::StaleGeneration));
        let last = take(&mut queue, 6)?;
        assert_eq!(last.key, 2);
        queue.finish(&last, None)?;
        assert_eq!(queue.next_due(), None);
        assert!(queue.select(AbsoluteTime::from_micros(10))?.is_none());
        assert!(matches!(
            queue.select(AbsoluteTime::from_micros(9)),
            Err(Error::TimeUncertain)
        ));
        Ok(())
    }

    #[test]
    fn declined_run_and_suspended_graph_head_preserve_the_next_job() -> Result<(), Error> {
        let mut queue = Queue::new(4, 2)?;
        let graph = FileIdentity::unix(1, 2);
        let now = AbsoluteTime::from_micros(1);
        for key in [1, 2, 3] {
            queue.insert(key, now, Some(graph))?;
        }
        queue.insert(4, now, None)?;
        assert_eq!(queue.select(now)?.ok_or(Error::NotReady)?.key(), 1);
        assert_eq!(queue.running, 0);
        assert!(queue.lanes.is_empty());

        let owner = take(&mut queue, 1)?;
        assert_eq!((owner.key, owner.serial), (1, 1));
        let independent = take(&mut queue, 1)?;
        assert_eq!((independent.key, independent.serial), (4, 2));
        queue.finish(
            &owner,
            Some(Resume {
                now,
                repeat_at: None,
            }),
        )?;
        assert_eq!(queue.select(now)?.ok_or(Error::NotReady)?.key(), 2);
        remove(&mut queue, 2)?;
        let successor = take(&mut queue, 1)?;
        assert_eq!((successor.key, successor.serial), (3, 3));
        queue.finish(&successor, None)?;
        queue.finish(&independent, None)?;
        assert!(queue.keys.is_empty() && queue.lanes.is_empty());
        Ok(())
    }
}
