//! Acceptance-order coordinates for working SERVICE bootstrap controls.

use crate::{Error, ServiceBootstrap, Slot, wire::envelope::Kind};
use alloc::vec::Vec;
use core::{mem::size_of, num::NonZeroU64};
use gnunet_types::Error as Fault;

#[derive(Clone, Copy)]
pub(crate) struct AcceptedRow {
    pub(crate) slot: Slot,
    pub(crate) sequence: NonZeroU64,
}

impl AcceptedRow {
    pub(super) fn new(slot: Slot, kind: Kind, sequence: u64) -> Option<Self> {
        let sequence = NonZeroU64::new(sequence)?;
        ServiceBootstrap::includes(kind).then_some(Self { slot, sequence })
    }
}

#[derive(Default)]
pub(super) struct AcceptedRows {
    rows: Vec<AcceptedRow>,
}

impl AcceptedRows {
    pub(super) fn bytes(&self) -> usize {
        self.bytes_for(self.rows.capacity())
    }

    pub(super) fn bytes_for(&self, slots: usize) -> usize {
        slots.max(self.rows.capacity()) * size_of::<AcceptedRow>()
    }

    pub(super) fn copy_with_capacity(&self, slots: usize) -> Result<Self, Error> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(slots.max(self.rows.capacity()))
            .map_err(|_| Fault::Capacity)?;
        rows.extend_from_slice(&self.rows);
        Ok(Self { rows })
    }

    pub(super) fn after(&self, after: u64) -> core::slice::Iter<'_, AcceptedRow> {
        let start = self.rows.partition_point(|r| r.sequence.get() <= after);
        self.rows[start..].iter()
    }

    pub(super) fn insert(&mut self, row: AcceptedRow) {
        if self
            .rows
            .last()
            .is_none_or(|last| last.sequence < row.sequence)
        {
            self.restore(row);
        } else {
            // A replacement can retain an old accepted position.
            let at = self.rows.partition_point(|r| r.sequence < row.sequence);
            debug_assert!(self.rows.len() < self.rows.capacity());
            self.rows.insert(at, row);
        }
    }

    pub(super) fn restore(&mut self, row: AcceptedRow) {
        // Admission/recovery reserves one order cell per backed message slot.
        debug_assert!(self.rows.len() < self.rows.capacity());
        self.rows.push(row);
    }

    pub(super) fn finish_restore(&mut self) {
        self.rows.sort_unstable_by_key(|row| row.sequence);
    }

    pub(super) fn remove(&mut self, sequence: NonZeroU64) {
        if let Ok(at) = self.rows.binary_search_by_key(&sequence, |r| r.sequence) {
            self.rows.remove(at);
        }
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(Slot) -> bool) {
        self.rows.retain(|row| keep(row.slot));
    }
}
