//! Bounded FIFO and parked work sharing one ring of generational slots.

use crate::{Error, Slot};
use core::ops::Range;
use gnunet_types::Error as Fault;

pub(crate) struct SlotQueue<S> {
    storage: S,
    head: usize,
    len: usize,
    // The ready prefix is FIFO. The parked suffix is unordered until a
    // publication moves matching slots to the ready tail.
    ready: usize,
    // Ready slots postponed during the current pass are its last slots.
    postponed: usize,
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> SlotQueue<S> {
    pub(crate) const fn in_storage(storage: S) -> Self {
        Self {
            storage,
            head: 0,
            len: 0,
            ready: 0,
            postponed: 0,
        }
    }

    pub(crate) fn into_storage(self) -> S {
        self.storage
    }

    pub(crate) fn capacity(&self) -> usize {
        self.storage.as_ref().len()
    }

    pub(crate) const fn has_ready(&self) -> bool {
        self.ready != 0
    }

    pub(crate) const fn has_untried_ready(&self) -> bool {
        self.ready > self.postponed
    }

    pub(crate) fn restart_ready_pass(&mut self) {
        let postponed = core::mem::take(&mut self.postponed);
        if postponed == 0 || postponed == self.ready {
            return;
        }
        // Restore the original precedence before another pass or a new wake.
        // Only the occupied ready prefix moves, even in a wrapped queue.
        if self.ready <= self.capacity() - self.head {
            self.storage.as_mut()[self.head..self.head + self.ready].rotate_right(postponed);
        } else {
            let split = self.ready - postponed;
            self.reverse_ready(0..split);
            self.reverse_ready(split..self.ready);
            self.reverse_ready(0..self.ready);
        }
    }

    fn reverse_ready(&mut self, range: Range<usize>) {
        for offset in 0..range.len() / 2 {
            let first = self.physical(range.start + offset);
            let last = self.physical(range.end - 1 - offset);
            self.storage.as_mut().swap(first, last);
        }
    }

    pub(crate) fn postponed(&self) -> impl Iterator<Item = Slot> + '_ {
        (self.ready - self.postponed..self.ready)
            .map(|offset| self.storage.as_ref()[self.physical(offset)])
    }

    /// Give the remaining ready slots a turn before this original retries.
    pub(crate) fn postpone(&mut self, slot: Slot) -> Result<(), Error> {
        self.vacant()?.append(slot, false).postponed += 1;
        Ok(())
    }

    pub(crate) fn get(&self, offset: usize) -> Option<Slot> {
        (offset < self.ready).then(|| self.storage.as_ref()[self.physical(offset)])
    }

    pub(crate) fn contains_ready(&self, slot: Slot) -> bool {
        let storage = self.storage.as_ref();
        let remaining = self.ready.min(storage.len() - self.head);
        storage[self.head..self.head + remaining].contains(&slot)
            || storage[..self.ready - remaining].contains(&slot)
    }

    fn physical(&self, offset: usize) -> usize {
        let tail = self.capacity() - self.head;
        if offset < tail {
            self.head + offset
        } else {
            offset - tail
        }
    }

    /// Reserve the next FIFO position without changing the queue until insertion.
    pub(crate) fn vacant(&mut self) -> Result<Vacant<'_, S>, Error> {
        self.vacant_in(None)
    }

    pub(crate) fn vacant_in(&mut self, storage: Option<S>) -> Result<Vacant<'_, S>, Error> {
        let expanded = storage.map(|storage| self.copy_to(storage)).transpose()?;
        let next = expanded.as_ref().unwrap_or(self);
        let position = next.tail()?;
        Ok(Vacant {
            queue: self,
            position,
            parked: None,
            expanded,
        })
    }

    /// Prepare a known parked slot without changing the queue on refusal.
    pub(crate) fn resume(&mut self, slot: Slot) -> Result<Vacant<'_, S>, Error> {
        let position = self.parked_position(slot).ok_or(Fault::Conflict)?;
        Ok(self.resume_at(slot, position))
    }

    pub(crate) fn vacant_or_parked(&mut self, slot: Slot) -> Result<Vacant<'_, S>, Error> {
        match self.parked_position(slot) {
            Some(position) => Ok(self.resume_at(slot, position)),
            None => self.vacant(),
        }
    }

    fn resume_at(&mut self, slot: Slot, position: usize) -> Vacant<'_, S> {
        Vacant {
            queue: self,
            position,
            parked: Some(slot),
            expanded: None,
        }
    }

    fn parked_position(&self, slot: Slot) -> Option<usize> {
        (self.ready..self.len)
            .map(|offset| self.physical(offset))
            .find(|&position| self.storage.as_ref()[position] == slot)
    }

    fn tail(&self) -> Result<usize, Error> {
        if self.len == self.capacity() {
            return Err(Fault::Capacity.into());
        }
        Ok(self.physical(self.len))
    }

    /// Preserve FIFO order, including when the occupied range wraps.
    pub(crate) fn copy_to(&self, mut storage: S) -> Result<Self, Error> {
        let cells = storage
            .as_mut()
            .get_mut(..self.len)
            .ok_or(Fault::Capacity)?;
        let source = self.storage.as_ref();
        let first = self.len.min(source.len() - self.head);
        let (prefix, suffix) = cells.split_at_mut(first);
        prefix.copy_from_slice(&source[self.head..self.head + first]);
        suffix.copy_from_slice(&source[..self.len - first]);
        Ok(Self {
            storage,
            head: 0,
            len: self.len,
            ready: self.ready,
            postponed: self.postponed,
        })
    }

    pub(crate) fn pop_front(&mut self) -> Option<Slot> {
        if !self.has_ready() {
            return None;
        }
        let original = self.storage.as_ref()[self.head];
        self.len -= 1;
        self.ready -= 1;
        self.postponed = self.postponed.min(self.ready);
        self.head = if self.len == 0 { 0 } else { self.physical(1) };
        Some(original)
    }

    pub(crate) fn park(&mut self, slot: Slot) -> Result<(), Error> {
        let tail = self.tail()?;
        self.storage.as_mut()[tail] = slot;
        self.len += 1;
        Ok(())
    }

    pub(crate) fn discard_parked(&mut self, slot: Slot) -> Result<(), Error> {
        let position = self.parked_position(slot).ok_or(Fault::Conflict)?;
        let last = self.physical(self.len - 1);
        self.storage.as_mut().swap(position, last);
        self.len -= 1;
        if self.len == 0 {
            self.head = 0;
        }
        Ok(())
    }

    /// Append the matching parked rows in caller-defined order. Ready rows
    /// never participate in the scan. Returning their range lets the owner
    /// update the row states without allocating a second list.
    pub(crate) fn wake<K: Ord>(
        &mut self,
        mut select: impl FnMut(Slot) -> Result<bool, Error>,
        key: impl Fn(Slot) -> K,
    ) -> Result<Range<usize>, Error> {
        let start = self.ready;
        let mut end = start;
        for offset in start..self.len {
            let at = self.physical(offset);
            if select(self.storage.as_ref()[at])? {
                let target = self.physical(end);
                self.storage.as_mut().swap(at, target);
                end += 1;
            }
        }
        if end - start > 1 {
            let count = end - start;
            let mut first = self.physical(start);
            if count > self.capacity() - first {
                self.storage.as_mut().rotate_left(self.head);
                self.head = 0;
                first = start;
            }
            self.storage.as_mut()[first..first + count].sort_unstable_by_key(|at| key(*at));
        }
        if end != start {
            self.restart_ready_pass();
            self.ready = end;
        }
        Ok(start..end)
    }

    /// Keep surviving rows in their respective partition, including across
    /// wraparound.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Slot) -> bool) {
        self.restart_ready_pass();
        let mut len = 0;
        let mut ready = 0;
        for offset in 0..self.len {
            let slot = self.storage.as_ref()[self.physical(offset)];
            if keep(slot) {
                if offset != len {
                    let target = self.physical(len);
                    self.storage.as_mut()[target] = slot;
                }
                len += 1;
                ready += usize::from(offset < self.ready);
            }
        }
        if len != self.len {
            self.len = len;
            self.ready = ready;
        }
        if len == 0 {
            self.head = 0;
        }
    }
}

pub(crate) struct Vacant<'queue, S> {
    queue: &'queue mut SlotQueue<S>,
    position: usize,
    parked: Option<Slot>,
    expanded: Option<SlotQueue<S>>,
}

impl<'queue, S: AsRef<[Slot]> + AsMut<[Slot]>> Vacant<'queue, S> {
    pub(crate) fn insert(self, slot: Slot) {
        self.append(slot, true);
    }

    fn append(self, slot: Slot, restart: bool) -> &'queue mut SlotQueue<S> {
        let position = self.position;
        let parked = self.parked;
        let queue = self.install_backing();
        if restart {
            queue.restart_ready_pass();
        }
        let at = queue.physical(queue.ready);
        debug_assert!(parked.is_none_or(|parked| parked == slot));
        queue.storage.as_mut()[position] = slot;
        queue.storage.as_mut().swap(at, position);
        queue.len += usize::from(parked.is_none());
        queue.ready += 1;
        queue
    }

    pub(crate) fn install_backing(self) -> &'queue mut SlotQueue<S> {
        if let Some(expanded) = self.expanded {
            *self.queue = expanded;
        }
        self.queue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "verify FIFO wraparound and generational membership after backpressure"
    )]
    fn caller_backed_slot_queue_wraps_without_exceeding_capacity() -> Result<(), Error> {
        let first = Slot {
            index: 1,
            generation: 1,
        };
        let second = Slot {
            index: 2,
            generation: 1,
        };
        let replacement = Slot {
            index: 1,
            generation: 2,
        };
        let mut storage = [replacement; 2];
        let mut queue = SlotQueue::in_storage(&mut storage[..]);
        assert!(!queue.contains_ready(replacement));
        queue.vacant()?.insert(first);
        queue.vacant()?.insert(second);
        assert!(matches!(
            queue.vacant(),
            Err(Error::Protocol(Fault::Capacity))
        ));
        assert!(queue.pop_front() == Some(first));
        let _ = queue.vacant()?;
        assert!(!queue.contains_ready(replacement));
        queue.vacant()?.insert(replacement);
        assert!(queue.contains_ready(second));
        assert!(queue.contains_ready(replacement));
        assert!(!queue.contains_ready(first));
        queue.retain(|slot| slot != first && slot != second);
        assert!(queue.pop_front() == Some(replacement));
        assert!(queue.pop_front().is_none());

        let mut empty = SlotQueue::in_storage(&mut storage[..0]);
        assert!(matches!(
            empty.vacant(),
            Err(Error::Protocol(Fault::Capacity))
        ));
        assert!(!empty.contains_ready(first));
        assert!(empty.pop_front().is_none());
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "check wake order across a wrapped work buffer"
    )]
    fn wake_appends_parked_slots_in_order_behind_ready_work() -> Result<(), Error> {
        let slot = |index| Slot {
            index,
            generation: 1,
        };
        let mut storage = [Slot::empty(); 4];
        let mut queue = SlotQueue::in_storage(&mut storage[..]);
        for index in 1..=3 {
            queue.vacant()?.insert(slot(index));
        }
        assert!(queue.pop_front() == Some(slot(1)));
        queue.park(slot(4))?;
        assert!(queue.pop_front() == Some(slot(2)));
        queue.park(slot(0))?;
        assert!(!queue.contains_ready(slot(4)));
        assert_eq!(queue.wake(|_| Ok(false), |at| at.index)?, 1..1);
        assert_eq!(queue.wake(|_| Ok(true), |at| at.index)?, 1..3);
        for index in [3, 0, 4] {
            assert!(queue.pop_front() == Some(slot(index)));
        }
        assert!(!queue.has_ready());
        Ok(())
    }
}
