//! Backing for walks that resume across turns.

use crate::{Error, HistoryCell, room_history::HistoryLayout, storage::RetainedBudget};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error as Fault;

pub(in crate::graph) struct RetainedMarks<'memory>(Storage<'memory>);

enum Storage<'memory> {
    Fixed(&'memory mut [HistoryCell]),
    #[cfg(feature = "alloc")]
    Owned(OwnedMarks),
}

impl<'memory> RetainedMarks<'memory> {
    #[cfg(feature = "alloc")]
    pub(in crate::graph) const fn owned() -> Self {
        Self(Storage::Owned(OwnedMarks {
            cells: Vec::new(),
            resident: 0,
        }))
    }

    pub(in crate::graph) fn fixed(cells: &'memory mut [HistoryCell]) -> Self {
        cells.fill(HistoryCell::EMPTY);
        Self(Storage::Fixed(cells))
    }

    pub(in crate::graph) fn into_fixed(self) -> Option<&'memory mut [HistoryCell]> {
        match self.0 {
            Storage::Fixed(cells) => Some(cells),
            #[cfg(feature = "alloc")]
            Storage::Owned(_) => None,
        }
    }

    pub(in crate::graph) fn capacity(&self) -> usize {
        match &self.0 {
            Storage::Fixed(cells) => cells.len(),
            #[cfg(feature = "alloc")]
            Storage::Owned(owned) => owned.cells.capacity(),
        }
    }

    pub(in crate::graph) fn reserve(
        &mut self,
        layout: HistoryLayout,
        budget: &mut RetainedBudget<'_>,
    ) -> Result<(), Error> {
        #[cfg(not(feature = "alloc"))]
        let _ = budget;
        match &mut self.0 {
            Storage::Fixed(cells) if layout.limit() <= cells.len() => Ok(()),
            Storage::Fixed(_) => Err(Fault::Capacity.into()),
            #[cfg(feature = "alloc")]
            Storage::Owned(owned) => owned.reserve(layout, budget),
        }
    }

    pub(in crate::graph) fn get(
        &self,
        layout: HistoryLayout,
        index: usize,
    ) -> Option<&HistoryCell> {
        let physical = self.physical(layout, index)?;
        match &self.0 {
            Storage::Fixed(cells) => cells.get(physical),
            #[cfg(feature = "alloc")]
            Storage::Owned(owned) => owned.cells.get(physical),
        }
    }

    pub(in crate::graph) fn get_mut(
        &mut self,
        layout: HistoryLayout,
        index: usize,
    ) -> Option<&mut HistoryCell> {
        let physical = self.physical(layout, index)?;
        self.cells_mut().get_mut(physical)
    }

    fn physical(&self, layout: HistoryLayout, index: usize) -> Option<usize> {
        match &self.0 {
            Storage::Fixed(_) => (index < layout.limit()).then_some(index),
            #[cfg(feature = "alloc")]
            Storage::Owned(owned) => layout.compact_offset(index, owned.resident),
        }
    }

    pub(in crate::graph) fn clear(&mut self) {
        self.cells_mut().fill(HistoryCell::EMPTY);
    }

    fn cells_mut(&mut self) -> &mut [HistoryCell] {
        match &mut self.0 {
            Storage::Fixed(cells) => cells,
            #[cfg(feature = "alloc")]
            Storage::Owned(owned) => &mut owned.cells,
        }
    }
}

#[cfg(feature = "alloc")]
struct OwnedMarks {
    cells: Vec<HistoryCell>,
    resident: usize,
}

#[cfg(feature = "alloc")]
impl OwnedMarks {
    fn reserve(
        &mut self,
        layout: HistoryLayout,
        budget: &mut RetainedBudget<'_>,
    ) -> Result<(), Error> {
        let (resident, detached) = self.cells.split_at(self.resident);
        let (resident_needed, detached_needed) = layout.widths();
        if resident_needed <= resident.len() && detached_needed <= detached.len() {
            return Ok(());
        }
        let prefix = resident.len().max(resident_needed);
        let width = prefix
            .checked_add(detached.len().max(detached_needed))
            .ok_or(Fault::Overflow)?;
        if width <= self.cells.capacity() {
            let old_len = self.cells.len();
            self.cells.resize(width, HistoryCell::EMPTY);
            self.cells.copy_within(self.resident..old_len, prefix);
            self.cells[self.resident..prefix].fill(HistoryCell::EMPTY);
            self.resident = prefix;
            return Ok(());
        }
        let bytes_for = super::HistoryWorkspace::required_bytes;
        let before = bytes_for(self.cells.capacity())?;
        if bytes_for(width)?.saturating_sub(before) > budget.remaining() {
            return Err(Fault::Capacity.into());
        }
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(width)
            .map_err(|_| Fault::Capacity)?;
        // The links inside marks are logical coordinates, so copying the
        // detached suffix after a larger prefix preserves an active cursor.
        cells.extend_from_slice(resident);
        cells.resize(prefix, HistoryCell::EMPTY);
        cells.extend_from_slice(detached);
        cells.resize(width, HistoryCell::EMPTY);
        let bytes = bytes_for(cells.capacity())?
            .checked_sub(before)
            .ok_or(Fault::Conflict)?;
        budget.charge(bytes)?;
        *self = Self {
            cells,
            resident: prefix,
        };
        Ok(())
    }
}
