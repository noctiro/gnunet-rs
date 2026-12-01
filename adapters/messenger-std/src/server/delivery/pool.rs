//! Connection FIFOs and deadline order over one bounded delivery pool.

use super::{Destination, Fault, Lane, Task};
use std::{iter, num::NonZeroU32};
use tokio::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Slot(NonZeroU32);

impl Slot {
    fn at(index: usize) -> Option<Self> {
        NonZeroU32::new(u32::try_from(index).ok()?.checked_add(1)?).map(Self)
    }

    fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

/// The slot is reusable; only its original sequence can release it.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::server) struct TaskId {
    slot: Slot,
    sequence: u64,
}

#[derive(Clone, Copy, Default)]
struct Chain {
    head: Option<Slot>,
    tail: Option<Slot>,
}

struct Cell<'c> {
    task: Option<Task<'c>>,
    previous: Option<Slot>,
    // Vacant slots instead use this link for the pool's free list.
    next: Option<Slot>,
    deadline_at: usize,
}

pub(in crate::server) struct Tasks<'c> {
    limit: usize,
    apps: usize,
    lanes: Vec<Chain>,
    cells: Vec<Cell<'c>>,
    free: Option<Slot>,
    // Each live task appears exactly once. Cells track their heap positions
    // so cancellation never leaves a tombstone in the deadline order.
    deadlines: Vec<Slot>,
}

impl<'c> Tasks<'c> {
    pub(in crate::server) fn new(limit: usize, apps: usize, peers: usize) -> Result<Self, Fault> {
        u32::try_from(limit).map_err(|_| Fault::Capacity)?;
        let lane_count = apps.checked_add(peers).ok_or(Fault::Overflow)?;
        let mut lanes = Vec::new();
        lanes
            .try_reserve_exact(lane_count)
            .map_err(|_| Fault::Capacity)?;
        lanes.resize(lane_count, Chain::default());
        Ok(Self {
            limit,
            apps,
            lanes,
            cells: Vec::new(),
            free: None,
            deadlines: Vec::new(),
        })
    }

    fn lane_index(&self, lane: Lane) -> Option<usize> {
        match lane {
            Lane::App(row) => (row < self.apps).then_some(row),
            Lane::Peer(row) => self
                .apps
                .checked_add(row)
                .filter(|row| *row < self.lanes.len()),
        }
    }

    pub(super) fn accepts(&self, destination: Destination<'c>) -> bool {
        self.lane_index(destination.lane()).is_some()
    }

    pub(in crate::server) fn is_full(&self) -> bool {
        self.deadlines.len() == self.limit
    }

    pub(in crate::server) fn is_empty(&self) -> bool {
        self.deadlines.is_empty()
    }

    pub(in crate::server) fn awaiting_frame(&self, id: TaskId) -> Option<&Task<'c>> {
        self.cells
            .get(id.slot.index())?
            .task
            .as_ref()
            .filter(|task| task.sequence == id.sequence && !task.queued)
    }

    pub(in crate::server) fn lane(&self, lane: Lane) -> impl Iterator<Item = (TaskId, &Task<'c>)> {
        let first = self.lane_index(lane).and_then(|row| self.lanes[row].head);
        iter::successors(first, |slot| self.cells[slot.index()].next).filter_map(|slot| {
            let task = self.cells[slot.index()].task.as_ref()?;
            Some((
                TaskId {
                    slot,
                    sequence: task.sequence,
                },
                task,
            ))
        })
    }

    pub(super) fn reserve(&mut self, count: usize) -> Result<bool, Fault> {
        let needed = self
            .deadlines
            .len()
            .checked_add(count)
            .ok_or(Fault::Overflow)?;
        if needed > self.limit {
            return Ok(false);
        }
        if needed > self.cells.capacity().min(self.deadlines.capacity()) {
            let capacity = needed
                .max(self.cells.capacity().saturating_mul(2))
                .min(self.limit);
            self.cells
                .try_reserve_exact(capacity.saturating_sub(self.cells.len()))
                .map_err(|_| Fault::Capacity)?;
            self.deadlines
                .try_reserve_exact(capacity.saturating_sub(self.deadlines.len()))
                .map_err(|_| Fault::Capacity)?;
        }
        Ok(true)
    }

    // Fanout preflights every lane and reserves the entire batch before this
    // call. The fixed slot width is checked when constructing the pool.
    pub(super) fn push_reserved(&mut self, task: Task<'c>) -> Result<TaskId, Fault> {
        let lane = self
            .lane_index(task.destination.lane())
            .ok_or(Fault::Stale)?;
        let slot = self
            .free
            .or_else(|| Slot::at(self.cells.len()))
            .ok_or(Fault::Capacity)?;
        let sequence = task.sequence;
        let previous = self.lanes[lane].tail;
        let deadline_at = self.deadlines.len();
        let cell = Cell {
            task: Some(task),
            previous,
            next: None,
            deadline_at,
        };
        if self.free.is_some() {
            self.free = self.cells[slot.index()].next;
            self.cells[slot.index()] = cell;
        } else {
            self.cells.push(cell);
        }
        if let Some(previous) = previous {
            self.cells[previous.index()].next = Some(slot);
        } else {
            self.lanes[lane].head = Some(slot);
        }
        self.lanes[lane].tail = Some(slot);
        self.deadlines.push(slot);
        self.sift_up(deadline_at);
        Ok(TaskId { slot, sequence })
    }

    pub(in crate::server) fn mark_queued(&mut self, id: TaskId) -> Result<(), Fault> {
        let task = self
            .cells
            .get_mut(id.slot.index())
            .and_then(|cell| cell.task.as_mut())
            .filter(|task| task.sequence == id.sequence && !task.queued)
            .ok_or(Fault::StaleGeneration)?;
        task.queued = true;
        Ok(())
    }

    pub(in crate::server) fn discard(&mut self, id: TaskId) {
        if self
            .cells
            .get(id.slot.index())
            .and_then(|cell| cell.task.as_ref())
            .is_some_and(|task| task.sequence == id.sequence)
        {
            self.remove(id.slot);
        }
    }

    pub(in crate::server) fn discard_lane(&mut self, lane: Lane) {
        if let Some(row) = self.lane_index(lane) {
            while let Some(slot) = self.lanes[row].head {
                self.remove(slot);
            }
        }
    }

    pub(in crate::server) fn discard_where(
        &mut self,
        mut predicate: impl FnMut(&Task<'c>) -> bool,
    ) {
        for index in 0..self.cells.len() {
            if self.cells[index].task.as_ref().is_some_and(&mut predicate)
                && let Some(slot) = Slot::at(index)
            {
                self.remove(slot);
            }
        }
    }

    pub(in crate::server) fn any(&self, mut predicate: impl FnMut(&Task<'c>) -> bool) -> bool {
        self.cells
            .iter()
            .filter_map(|cell| cell.task.as_ref())
            .any(&mut predicate)
    }

    pub(in crate::server) fn clear(&mut self) {
        self.cells.clear();
        self.lanes.fill(Chain::default());
        self.deadlines.clear();
        self.free = None;
    }

    pub(in crate::server) fn deadline(&self) -> Option<Instant> {
        let first = self.deadlines.first()?;
        self.cells[first.index()]
            .task
            .as_ref()
            .map(|task| task.until)
    }

    pub(in crate::server) fn pop_expired(&mut self, now: Instant) -> Option<Task<'c>> {
        if self.deadline()? > now {
            return None;
        }
        self.remove(*self.deadlines.first()?)
    }

    fn remove(&mut self, slot: Slot) -> Option<Task<'c>> {
        let cell = &mut self.cells[slot.index()];
        let task = cell.task.take()?;
        let (previous, next, at) = (cell.previous, cell.next, cell.deadline_at);
        cell.next = self.free;
        self.free = Some(slot);
        let lane = self.lane_index(task.destination.lane())?;
        if let Some(previous) = previous {
            self.cells[previous.index()].next = next;
        } else {
            self.lanes[lane].head = next;
        }
        if let Some(next) = next {
            self.cells[next.index()].previous = previous;
        } else {
            self.lanes[lane].tail = previous;
        }
        self.deadlines.swap_remove(at);
        if let Some(moved) = self.deadlines.get(at) {
            self.cells[moved.index()].deadline_at = at;
            if at > 0 && self.earlier(at, (at - 1) / 2) {
                self.sift_up(at);
            } else {
                self.sift_down(at);
            }
        }
        Some(task)
    }

    fn earlier(&self, left: usize, right: usize) -> bool {
        let key = |at: usize| {
            self.cells[self.deadlines[at].index()]
                .task
                .as_ref()
                .map(|task| (task.until, task.sequence))
        };
        key(left) < key(right)
    }

    fn swap_deadlines(&mut self, left: usize, right: usize) {
        self.deadlines.swap(left, right);
        self.cells[self.deadlines[left].index()].deadline_at = left;
        self.cells[self.deadlines[right].index()].deadline_at = right;
    }

    fn sift_up(&mut self, mut child: usize) {
        while child > 0 {
            let parent = (child - 1) / 2;
            if !self.earlier(child, parent) {
                break;
            }
            self.swap_deadlines(child, parent);
            child = parent;
        }
    }

    fn sift_down(&mut self, mut parent: usize) {
        while parent < self.deadlines.len() / 2 {
            let left = 2 * parent + 1;
            let right = left + 1;
            let child = if right < self.deadlines.len() && self.earlier(right, left) {
                right
            } else {
                left
            };
            if !self.earlier(child, parent) {
                break;
            }
            self.swap_deadlines(child, parent);
            parent = child;
        }
    }
}

#[cfg(test)]
mod tests;
