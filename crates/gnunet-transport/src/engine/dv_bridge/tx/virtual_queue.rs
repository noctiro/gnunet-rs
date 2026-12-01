//! Reusable attempt slots with independent stream and scheduling indexes.
use super::{
    ClientId, Engine, VirtualAttempt, VirtualPacket, VirtualPlan, VirtualPrepared, VirtualRow,
    VirtualState,
};
use crate::slots::{self, Arena};
use alloc::{collections::VecDeque, vec::Vec};
use core::num::NonZeroUsize;
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, FrameInput};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::engine) struct Key {
    pub(super) slot: usize,
    pub(super) serial: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stream {
    origin: Option<u64>,
    target: usize,
}

impl Stream {
    fn new(origin: Option<&ClientId>, target: usize) -> Self {
        Self {
            origin: origin.map(|owner| owner.serial),
            target,
        }
    }
}

impl VirtualRow {
    fn stream(&self) -> Option<Stream> {
        let VirtualState::Staged { origin, .. } = &self.state else {
            return None;
        };
        // The Engine allows only one DV source until all its debts settle.
        // Controls share the prefix of the index and bypass stream order.
        (!self.control).then(|| Stream::new(origin.as_ref(), self.path.slot))
    }

    fn order(&self) -> (Option<Stream>, u64) {
        (self.stream(), self.serial)
    }

    fn live(&self, now: u64) -> bool {
        self.staged() && !self.canceled && now < self.expires
    }

    fn next(&self) -> Option<NonZeroUsize> {
        match self.state {
            VirtualState::Staged { next, .. } => next,
            VirtualState::Admitted { .. } => None,
        }
    }
}

pub(super) struct Position {
    slot: usize,
    ordered: usize,
    stream: Option<StreamPosition>,
}

enum StreamPosition {
    Head(usize),
    Follower(usize),
}

/// An insertion into the same Engine transaction that reserved its storage.
pub(super) struct Insertion {
    ordered: usize,
    previous: Option<usize>,
}

pub(super) enum Admission<T, E> {
    Accepted { charge: usize, value: T },
    Refused(E),
    DetachedOnRefusal { charge: usize },
}

/// Both scheduling indexes contain only staged frames. A slot remains live
/// after admission until the original Actor claim comes back.
pub(super) struct Queue {
    rows: Arena<VirtualRow>,
    // Ordered by (stream, serial), with controls first.
    staged: Vec<usize>,
    // The first staged slot of each ordinary stream, ordered by serial.
    heads: VecDeque<usize>,
}

impl Queue {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: Arena::new(limit)?,
            staged: Vec::new(),
            heads: VecDeque::new(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    fn row(&self, slot: usize) -> Option<&VirtualRow> {
        self.rows.get(slot)
    }

    pub(super) fn get(&self, key: Key) -> Option<&VirtualRow> {
        self.row(key.slot).filter(|row| row.serial == key.serial)
    }

    pub(super) fn cancel(&mut self, mut matches: impl FnMut(&VirtualRow) -> bool) {
        for row in self.rows.iter_mut() {
            if matches(row) {
                row.canceled = true;
            }
        }
    }

    pub(super) fn cancel_staged(&mut self, mut matches: impl FnMut(&VirtualRow) -> bool) {
        for &slot in &self.staged {
            if let Some(row) = self.rows.get_mut(slot)
                && matches(row)
            {
                row.canceled = true;
            }
        }
    }

    pub(super) fn release_idle_storage(&mut self) {
        self.rows.release_idle_storage(0);
        slots::release_empty(&mut self.staged);
        if self.heads.is_empty() {
            self.heads = VecDeque::new();
        }
    }

    pub(super) fn reserve(&mut self, plan: &VirtualPlan, limit: usize) -> Result<Insertion, Error> {
        self.rows.reserve(limit)?;
        slots::reserve_vec(&mut self.staged, limit)?;
        let stream = (!plan.control).then(|| Stream::new(plan.origin.as_ref(), plan.path.key.slot));
        // New serials follow every existing one. Insert after the last item
        // in this stream, or after the last control for a new control.
        let before = |&slot: &usize| self.row(slot).is_some_and(|row| row.stream() <= stream);
        let ordered = if self.staged.last().is_none_or(before) {
            self.staged.len()
        } else {
            self.staged.partition_point(before)
        };
        let previous = stream.and_then(|stream| {
            self.staged[..ordered]
                .last()
                .copied()
                .filter(|&slot| self.row(slot).and_then(VirtualRow::stream) == Some(stream))
        });
        if !plan.control && previous.is_none() {
            slots::reserve_deque(&mut self.heads, limit)?;
        }
        Ok(Insertion { ordered, previous })
    }

    pub(super) fn push(&mut self, prepared: VirtualPrepared, bytes: FrameBuffer) -> Key {
        let VirtualPlan {
            path,
            job,
            origin,
            mid,
            remote,
            expires,
            control,
        } = prepared.plan;
        let serial = prepared.serial;
        let Insertion { ordered, previous } = prepared.insertion;
        let row = VirtualRow {
            serial,
            path: path.key,
            job,
            mid,
            state: VirtualState::Staged {
                bytes,
                origin,
                next: None,
            },
            expires,
            control,
            remote,
            canceled: false,
        };
        let slot = self.rows.insert(row);
        if !control {
            if let Some(previous) = previous {
                self.set_next(previous, link(slot));
            } else {
                debug_assert!(
                    self.heads
                        .back()
                        .is_none_or(|&head| self.serial(head) < Some(serial))
                );
                self.heads.push_back(slot);
            }
        }
        self.staged.insert(ordered, slot);
        Key { slot, serial }
    }

    fn order(&self, slot: usize) -> Option<(Option<Stream>, u64)> {
        self.row(slot).map(VirtualRow::order)
    }

    fn serial(&self, slot: usize) -> Option<u64> {
        self.row(slot).map(|row| row.serial)
    }

    fn position(&self, slot: usize, row: &VirtualRow) -> Result<Position, Error> {
        let ordered = if self.staged.first() == Some(&slot) {
            0
        } else if self.staged.last() == Some(&slot) {
            self.staged.len() - 1
        } else {
            self.staged
                .binary_search_by_key(&Some(row.order()), |&slot| self.order(slot))
                .map_err(|_| Error::Conflict)?
        };
        let stream = if row.control {
            None
        } else if let Some(&previous) = self.staged[..ordered].last()
            && self.row(previous).and_then(VirtualRow::next) == link(slot)
        {
            Some(StreamPosition::Follower(previous))
        } else {
            let head = if self.heads.front() == Some(&slot) {
                0
            } else if self.heads.back() == Some(&slot) {
                self.heads.len() - 1
            } else {
                self.heads
                    .binary_search_by_key(&Some(row.serial), |&slot| self.serial(slot))
                    .map_err(|_| Error::Conflict)?
            };
            Some(StreamPosition::Head(head))
        };
        Ok(Position {
            slot,
            ordered,
            stream,
        })
    }

    fn set_next(&mut self, slot: usize, successor: Option<NonZeroUsize>) {
        if let Some(row) = self.rows.get_mut(slot)
            && let VirtualState::Staged { next, .. } = &mut row.state
        {
            *next = successor;
        }
    }

    fn unstage(&mut self, position: Position, next: Option<NonZeroUsize>) {
        match position.stream {
            Some(StreamPosition::Follower(previous)) => self.set_next(previous, next),
            Some(StreamPosition::Head(head)) => {
                let _removed = self.heads.remove(head);
                if let Some(next) = next {
                    let slot = next.get() - 1;
                    let serial = self.serial(slot);
                    let index = if self
                        .heads
                        .back()
                        .is_none_or(|&head| self.serial(head) < serial)
                    {
                        self.heads.len()
                    } else {
                        self.heads
                            .partition_point(|&head| self.serial(head) < serial)
                    };
                    self.heads.insert(index, slot);
                }
            }
            None => {}
        }
        self.staged.remove(position.ordered);
    }

    pub(super) fn remove(
        &mut self,
        key: Key,
        accept: impl FnOnce(&VirtualRow) -> bool,
    ) -> Result<VirtualRow, Error> {
        let row = self
            .get(key)
            .filter(|row| accept(row))
            .ok_or(Error::Stale)?;
        if let VirtualState::Staged { next, .. } = row.state {
            let position = self.position(key.slot, row)?;
            self.unstage(position, next);
        }
        self.rows.remove(key.slot).ok_or(Error::Conflict)
    }

    pub(super) fn retired(&self, now: u64) -> Option<Key> {
        self.staged.iter().find_map(|&slot| {
            let row = self.row(slot)?;
            (row.canceled || now >= row.expires).then_some(Key {
                slot,
                serial: row.serial,
            })
        })
    }

    pub(super) fn last_staged(&self) -> Option<Key> {
        let &slot = self.staged.last()?;
        Some(Key {
            slot,
            serial: self.row(slot)?.serial,
        })
    }

    pub(super) fn select<'a>(
        &'a self,
        engine: &'a Engine,
        mut eligible: impl FnMut(&VirtualPacket<'a>) -> bool,
    ) -> Option<VirtualPacket<'a>> {
        let now = engine.last_monotonic;
        for &slot in &self.staged {
            let row = self.row(slot)?;
            if !row.control {
                break;
            }
            if row.live(now)
                && let Some(packet) = row.packet(engine, slot)
                && eligible(&packet)
            {
                return Some(packet);
            }
        }

        for (index, &head) in self.heads.iter().enumerate() {
            let row = self.row(head)?;
            if !row.live(now) {
                return self.select_with_retired_heads(engine, index, eligible);
            }
            if let Some(packet) = row.packet(engine, head)
                && eligible(&packet)
            {
                return Some(packet);
            }
        }
        None
    }

    fn select_with_retired_heads<'a>(
        &'a self,
        engine: &'a Engine,
        start: usize,
        mut eligible: impl FnMut(&VirtualPacket<'a>) -> bool,
    ) -> Option<VirtualPacket<'a>> {
        let now = engine.last_monotonic;
        let mut oldest: Option<VirtualPacket<'_>> = None;
        for &head in self.heads.range(start..) {
            let row = self.row(head)?;
            // The staged head's serial bounds all later frames in its stream.
            if oldest
                .as_ref()
                .is_some_and(|best| best.key.serial < row.serial)
            {
                break;
            }
            let Some((slot, row)) = self.first_live(head, row, now) else {
                continue;
            };
            if oldest
                .as_ref()
                .is_none_or(|best| row.serial < best.key.serial)
                && let Some(packet) = row.packet(engine, slot)
                && eligible(&packet)
            {
                if slot == head {
                    return Some(packet);
                }
                oldest = Some(packet);
            }
        }
        oldest
    }

    fn first_live<'a>(
        &'a self,
        mut slot: usize,
        mut row: &'a VirtualRow,
        now: u64,
    ) -> Option<(usize, &'a VirtualRow)> {
        while !row.live(now) {
            slot = row.next()?.get() - 1;
            row = self.row(slot)?;
        }
        Some((slot, row))
    }

    pub(super) fn admission_position(&self, key: Key, now: u64) -> Result<Position, Error> {
        let row = self.get(key).ok_or(Error::Stale)?;
        if !row.live(now) {
            return Err(Error::NotReady);
        }
        let position = self.position(key.slot, row)?;
        if matches!(position.stream, Some(StreamPosition::Follower(_))) {
            let mut next = link(key.slot);
            for &slot in self.staged[..position.ordered].iter().rev() {
                let Some(row) = self.row(slot).filter(|row| row.next() == next) else {
                    break;
                };
                if row.live(now) {
                    return Err(Error::NotReady);
                }
                next = link(slot);
            }
        }
        Ok(position)
    }

    pub(super) fn try_admit<T, E>(
        &mut self,
        position: Position,
        attempt: VirtualAttempt,
        accept: impl FnOnce(VirtualAttempt, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Admission<T, E>, Error> {
        let row = self.rows.get_mut(position.slot).ok_or(Error::Conflict)?;
        let VirtualState::Staged { bytes, next, .. } = &mut row.state else {
            return Err(Error::Conflict);
        };
        let charge = bytes.retained_bytes();
        let claim = attempt.claim;
        Ok(match accept(attempt, bytes.input()) {
            Ok(value) => {
                let next = *next;
                row.state = VirtualState::Admitted { claim };
                self.unstage(position, next);
                Admission::Accepted { charge, value }
            }
            Err(_) if bytes.is_empty() => Admission::DetachedOnRefusal { charge },
            Err(error) => Admission::Refused(error),
        })
    }
}

fn link(slot: usize) -> Option<NonZeroUsize> {
    // Vec slots fit within isize::MAX. One-based links leave zero for None.
    NonZeroUsize::new(slot + 1)
}
