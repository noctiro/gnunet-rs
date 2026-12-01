//! Resident deletion timers and transient retention candidates.

use crate::{
    Error, Hash, MessagePhase, ShortHash, Slot, graph::discourse_kind, state::Node,
    storage::Backing,
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::mem::size_of;
use gnunet_types::Error as Fault;

use super::RoomHistory;

const WORD_BITS: usize = u64::BITS as usize;

/// Caller-owned maintenance storage for up to 64 resident message slots.
#[derive(Clone, Copy)]
pub struct HistoryMaintenanceCell {
    deletions: u64,
    discourse: u64,
    recheck: u64,
}

impl HistoryMaintenanceCell {
    /// A cell with no scheduled or transient messages.
    pub const EMPTY: Self = Self {
        deletions: 0,
        discourse: 0,
        recheck: 0,
    };

    /// Cells required for one room's resident message capacity.
    pub const fn cells_per_room(messages: usize) -> usize {
        messages.div_ceil(WORD_BITS)
    }
}

type Cell = HistoryMaintenanceCell;

pub(super) struct Maintenance<'id> {
    words: Backing<Cell, &'id mut [Cell]>,
    first_delete: Option<u64>,
    recheck_count: usize,
    discourse_count: usize,
    recheck_all: bool,
}

impl<'id> Maintenance<'id> {
    pub(super) fn fixed(words: &'id mut [Cell]) -> Self {
        words.fill(Cell::EMPTY);
        Self::new(Backing::fixed(words))
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn owned() -> Self {
        Self::new(Backing::Owned(Vec::new()))
    }

    const fn new(words: Backing<Cell, &'id mut [Cell]>) -> Self {
        Self {
            words,
            first_delete: None,
            recheck_count: 0,
            discourse_count: 0,
            recheck_all: false,
        }
    }

    pub(super) fn into_fixed(self) -> Option<&'id mut [Cell]> {
        self.words.into_fixed()
    }

    pub(super) const fn required_bytes(slots: usize) -> usize {
        Cell::cells_per_room(slots) * size_of::<Cell>()
    }

    pub(super) fn bytes(&self) -> usize {
        self.words.capacity() * size_of::<Cell>()
    }

    #[cfg(feature = "alloc")]
    pub(super) fn bytes_for(&self, slots: usize) -> usize {
        self.bytes().max(Self::required_bytes(slots))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn extend_for(&self, slots: usize) -> Result<Option<Vec<Cell>>, Error> {
        let count = Cell::cells_per_room(slots);
        if count <= self.words.as_ref().len() {
            return Ok(None);
        }
        let mut words = Vec::new();
        words
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        words.extend_from_slice(self.words.as_ref());
        words.resize(words.capacity(), Cell::EMPTY);
        Ok(Some(words))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn install(&mut self, words: Vec<Cell>) {
        self.words = Backing::Owned(words);
    }

    pub(super) fn schedule_deletion(&mut self, index: usize, deadline: u64) {
        let (word, bit) = position(index);
        self.words.as_mut()[word].deletions |= bit;
        self.first_delete = Some(self.first_delete.map_or(deadline, |old| old.min(deadline)));
    }

    fn unindex_deletion(&mut self, index: usize, deadline: u64) -> bool {
        let (word, bit) = position(index);
        self.words.as_mut()[word].deletions &= !bit;
        self.first_delete == Some(deadline)
    }

    fn deletions(&self) -> impl Iterator<Item = usize> + '_ {
        self.words
            .as_ref()
            .iter()
            .enumerate()
            .flat_map(|(word, cell)| positions(word, cell.deletions))
    }

    pub(super) fn track_discourse(&mut self, index: usize, active: bool) {
        let (word, bit) = position(index);
        let cell = &mut self.words.as_mut()[word];
        match (cell.discourse & bit != 0, active) {
            (false, true) => {
                cell.discourse |= bit;
                cell.recheck |= bit;
                self.discourse_count += 1;
                self.recheck_count += 1;
            }
            (true, false) => {
                cell.discourse &= !bit;
                self.discourse_count -= 1;
                self.recheck_count -= usize::from(cell.recheck & bit != 0);
                cell.recheck &= !bit;
            }
            _ => {}
        }
    }

    fn has_discourse_work(&self) -> bool {
        self.recheck_count != 0 || self.recheck_all && self.discourse_count != 0
    }

    /// Recheck the current candidates against the final subscription state
    /// of this turn. An interval expiry can invalidate the whole active set.
    fn prune_discourse(
        &mut self,
        mut keep: impl FnMut(usize) -> Result<bool, Error>,
    ) -> Result<Option<usize>, Error> {
        if !self.has_discourse_work() {
            return Ok(None);
        }
        if core::mem::take(&mut self.recheck_all) {
            for cell in self.words.as_mut() {
                cell.recheck = cell.discourse;
            }
            self.recheck_count = self.discourse_count;
        }
        let mut first = None;
        for (word, cell) in self.words.as_mut().iter_mut().enumerate() {
            for index in positions(word, cell.recheck) {
                if keep(index)? {
                    if first.is_none() {
                        first = Some(index);
                    }
                } else {
                    cell.recheck &= !position(index).1;
                    self.recheck_count -= 1;
                }
            }
        }
        Ok(first)
    }

    fn discourse_due(&self, index: usize) -> bool {
        let (word, bit) = position(index);
        self.words.as_ref()[word].recheck & bit != 0
    }
}

const fn position(index: usize) -> (usize, u64) {
    (index / WORD_BITS, 1 << (index % WORD_BITS))
}

fn positions(word: usize, mut bits: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let offset = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        Some(word * WORD_BITS + offset)
    })
}

pub(crate) enum PendingDiscourses {
    None,
    One(Slot),
    Several,
}

pub(super) fn live_discourse(node: &Node) -> bool {
    node.epoch_indexed
        && node.auth.is_some()
        && discourse_kind(node.kind)
        && node.phase != MessagePhase::Deleted
        && node.discourse.is_some()
}

pub(super) fn live_deletion(node: &Node) -> Option<u64> {
    (node.epoch_indexed && node.phase != MessagePhase::Deleted)
        .then_some(node.delete_at)
        .flatten()
}

impl RoomHistory<'_> {
    pub(crate) fn schedule_deletion(
        &mut self,
        at: Slot,
        due: u64,
        cause: Hash,
    ) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        node.delete_at = Some(node.delete_at.map_or(due, |old| old.min(due)));
        node.deleted_by = Some(cause);
        if let Some(due) = live_deletion(node) {
            self.maintenance.schedule_deletion(at.index, due);
        }
        Ok(())
    }

    pub(crate) const fn deletion_deadline(&self) -> Option<u64> {
        self.maintenance.first_delete
    }

    pub(crate) fn due_deletion(&self, now: u64) -> Result<Option<Slot>, Error> {
        if self.deletion_deadline().is_none_or(|due| due > now) {
            return Ok(None);
        }
        for index in self.maintenance.deletions() {
            let at = self.table.slot_at(index).ok_or(Fault::Conflict)?;
            let time = live_deletion(self.table.get(at)?).ok_or(Fault::Conflict)?;
            if time <= now {
                return Ok(Some(at));
            }
        }
        Err(Fault::Conflict.into())
    }

    pub(crate) fn refresh_discourse(&mut self, at: Slot) -> Result<(), Error> {
        self.maintenance
            .track_discourse(at.index, live_discourse(self.table.get(at)?));
        Ok(())
    }

    pub(super) fn restore_timer(&mut self, at: Slot) -> Result<(), Error> {
        if let Some(due) = live_deletion(self.table.get(at)?) {
            self.maintenance.schedule_deletion(at.index, due);
        }
        Ok(())
    }

    fn forget_maintenance(&mut self, at: Slot, scheduled: Option<u64>) -> Result<(), Error> {
        self.maintenance.track_discourse(at.index, false);
        if let Some(time) = scheduled
            && self.maintenance.unindex_deletion(at.index, time)
        {
            let mut first = None;
            for index in self.maintenance.deletions() {
                let at = self.table.slot_at(index).ok_or(Fault::Conflict)?;
                let due = live_deletion(self.table.get(at)?).ok_or(Fault::Conflict)?;
                first = Some(first.map_or(due, |old: u64| old.min(due)));
            }
            self.maintenance.first_delete = first;
        }
        Ok(())
    }

    /// Publish the tombstone after erasing the original bytes. Its signed
    /// ancestry remains available, but retired timer and work cannot reopen it.
    pub(crate) fn finish_erasure(&mut self, at: Slot, cause: Option<Hash>) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        let scheduled = live_deletion(node);
        if discourse_kind(node.kind) {
            node.delete_at = None;
            node.deleted_by = None;
        } else {
            node.deleted_by = cause;
        }
        if node.phase != MessagePhase::Rejected || discourse_kind(node.kind) {
            node.semantic_applied = true;
        }
        node.phase = MessagePhase::Deleted;
        self.forget_maintenance(at, scheduled)?;
        #[cfg(feature = "alloc")]
        self.refresh_decryption(at)?;
        self.refresh_waiting(at)
    }

    pub(super) fn remove_maintenance(&mut self, at: Slot) -> Result<(), Error> {
        self.forget_maintenance(at, live_deletion(self.table.get(at)?))
    }

    pub(crate) fn invalidate_discourse(&mut self) {
        self.maintenance.recheck_all = true;
    }

    pub(crate) fn has_discourse_work(&self) -> bool {
        self.maintenance.has_discourse_work()
    }

    pub(crate) fn check_discourse(
        &mut self,
        cutoff: impl Fn(&ShortHash) -> u64,
    ) -> Result<PendingDiscourses, Error> {
        let table = &self.table;
        let first = self.maintenance.prune_discourse(|index| {
            let at = table.slot_at(index).ok_or(Fault::Conflict)?;
            let node = table.get(at)?;
            let discourse = node.discourse.as_ref().ok_or(Fault::Conflict)?;
            Ok(node.timestamp < cutoff(discourse))
        })?;
        Ok(match (first, self.maintenance.recheck_count) {
            (None, _) => PendingDiscourses::None,
            (Some(index), 1) => {
                PendingDiscourses::One(table.slot_at(index).ok_or(Fault::Conflict)?)
            }
            (Some(_), _) => PendingDiscourses::Several,
        })
    }

    pub(crate) fn discourse_due(&self, at: Slot) -> bool {
        self.maintenance.discourse_due(at.index)
    }
}
