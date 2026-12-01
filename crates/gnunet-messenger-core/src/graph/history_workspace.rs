//! Slot-indexed cursors for an immutable room walk.

mod retained;

use crate::{
    Error,
    room_history::{HistoryEntry, HistoryId, HistoryLayout, HistoryRead},
    storage::Backing,
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use gnunet_types::Error as Fault;
pub(super) use retained::RetainedMarks;

/// One caller-supplied history mark. Contents are private to the workspace.
#[derive(Clone, Copy)]
pub struct HistoryCell {
    walk: u64,
    previous: Option<NonZeroUsize>,
}

impl HistoryCell {
    /// An unused mark for initializing caller-owned memory.
    pub const EMPTY: Self = Self {
        walk: 0,
        previous: None,
    };
}

/// Reusable workspace for an immutable room's history walk. It needs one cell
/// per backed message slot and detached record, and holds no message payloads.
pub struct HistoryWorkspace<'memory> {
    cells: Backing<HistoryCell, &'memory mut [HistoryCell]>,
    marks: Marks,
    #[cfg(feature = "alloc")]
    grow_to: usize,
}

#[cfg(feature = "alloc")]
impl HistoryWorkspace<'static> {
    /// Allocate a workspace once. Starting or walking history does not grow it.
    pub fn new(message_slots: usize) -> Result<Self, Error> {
        if message_slots == 0 {
            return Err(Fault::InvalidInput.into());
        }
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(message_slots)
            .map_err(|_| Fault::Capacity)?;
        cells.resize(message_slots, HistoryCell::EMPTY);
        Ok(Self {
            cells: Backing::Owned(cells),
            marks: Marks::EMPTY,
            grow_to: message_slots,
        })
    }

    /// Start with no allocation and grow on the first walk that requires more
    /// cells, up to the caller's explicit limit. Later walks reuse the cells.
    #[must_use]
    pub const fn growable(maximum_cells: usize) -> Self {
        Self {
            cells: Backing::Owned(Vec::new()),
            marks: Marks::EMPTY,
            grow_to: maximum_cells,
        }
    }

    /// Reserve bounded scratch without charging it as retained history.
    pub(crate) fn budgeted(message_slots: usize, remaining: usize) -> Result<Self, Error> {
        if Self::required_bytes(message_slots)? > remaining {
            return Err(Fault::Capacity.into());
        }
        let workspace = Self::new(message_slots)?;
        if workspace.bytes()? > remaining {
            return Err(Fault::Capacity.into());
        }
        Ok(workspace)
    }
}

impl<'memory> HistoryWorkspace<'memory> {
    /// Prepare memory provided by the caller without allocating. Cells may be
    /// reused from a previous workspace.
    pub fn from_cells(cells: &'memory mut [HistoryCell]) -> Result<Self, Error> {
        if cells.is_empty() {
            return Err(Fault::InvalidInput.into());
        }
        cells.fill(HistoryCell::EMPTY);
        Ok(Self {
            cells: Backing::fixed(cells),
            marks: Marks::EMPTY,
            #[cfg(feature = "alloc")]
            grow_to: 0,
        })
    }

    pub(crate) fn required_bytes(message_slots: usize) -> Result<usize, Error> {
        message_slots
            .checked_mul(core::mem::size_of::<HistoryCell>())
            .ok_or_else(|| Fault::Overflow.into())
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn bytes(&self) -> Result<usize, Error> {
        Self::required_bytes(self.cells.capacity())
    }

    pub(crate) fn start(&mut self, message_slots: usize, root: usize) -> Result<Walk<'_>, Error> {
        #[cfg(feature = "alloc")]
        if let Backing::Owned(cells) = &mut self.cells
            && cells.len() < message_slots
            && message_slots <= self.grow_to
        {
            let len = message_slots
                .max(cells.len().saturating_mul(2))
                .min(self.grow_to);
            cells
                .try_reserve_exact(len - cells.len())
                .map_err(|_| Fault::Capacity)?;
            cells.resize(len, HistoryCell::EMPTY);
        }
        let cells = self.cells.as_mut();
        if message_slots > cells.len() {
            return Err(Fault::Capacity.into());
        }
        self.marks.restart(|| cells.fill(HistoryCell::EMPTY));
        let mut walk = Walk {
            cells: &mut cells[..message_slots],
            marks: &mut self.marks,
        };
        walk.schedule(root)?;
        Ok(walk)
    }

    pub(crate) fn start_history<R: HistoryRead>(
        &mut self,
        history: R,
        root: HistoryId,
    ) -> Result<HistoryWalk<'_, R>, Error> {
        let layout = history.layout();
        let (resident, detached) = layout.widths();
        let width = resident.checked_add(detached).ok_or(Fault::Overflow)?;
        let offset = layout
            .compact_offset(root.index(), resident)
            .ok_or(Fault::Conflict)?;
        let walk = self.start(width, offset)?;
        Ok(HistoryWalk {
            history,
            layout,
            walk,
        })
    }
}

/// Typed traversal of one immutable logical directory. The compact marks
/// store indices; the reader owns generation resolution for each pop.
pub(crate) struct HistoryWalk<'work, R> {
    history: R,
    layout: HistoryLayout,
    walk: Walk<'work>,
}

impl<R: HistoryRead> HistoryWalk<'_, R> {
    pub(crate) fn locate(&mut self, hash: &crate::Hash) -> Result<Option<HistoryId>, Error> {
        self.history.locate(hash)
    }

    pub(crate) fn schedule(&mut self, id: HistoryId) -> Result<(), Error> {
        let (resident, _) = self.layout.widths();
        self.walk.schedule(
            self.layout
                .compact_offset(id.index(), resident)
                .ok_or(Fault::Conflict)?,
        )
    }

    pub(crate) fn contains(&self, id: HistoryId) -> bool {
        let (resident, _) = self.layout.widths();
        self.layout
            .compact_offset(id.index(), resident)
            .is_some_and(|offset| self.walk.contains(offset))
    }

    pub(crate) fn discard_top(&mut self) {
        self.walk.pop();
    }

    pub(crate) fn pop(&mut self) -> Result<Option<(HistoryId, HistoryEntry)>, Error> {
        let Some(offset) = self.walk.pop() else {
            return Ok(None);
        };
        let index = self.layout.logical_index(offset).ok_or(Fault::Conflict)?;
        self.history.read(index).map(Some)
    }
}

/// Compact stack plus visited set. The owner can keep the cursor across turns
/// as long as logical indices keep their identity until the traversal ends.
pub(super) struct Marks {
    id: u64,
    head: Option<NonZeroUsize>,
}

impl Marks {
    pub(super) const EMPTY: Self = Self { id: 0, head: None };

    pub(super) fn restart(&mut self, reset: impl FnOnce()) {
        self.id = self.id.checked_add(1).unwrap_or_else(|| {
            reset();
            1
        });
        self.clear();
    }

    pub(super) fn clear(&mut self) {
        self.head = None;
    }

    pub(super) fn front(&self) -> Option<usize> {
        self.head.map(|head| head.get() - 1)
    }

    fn contains(&self, cells: &[HistoryCell], index: usize) -> bool {
        cells.get(index).is_some_and(|cell| cell.walk == self.id)
    }

    pub(super) fn schedule(&mut self, cell: &mut HistoryCell, index: usize) -> Result<(), Error> {
        if cell.walk != self.id {
            let head = NonZeroUsize::MIN
                .checked_add(index)
                .ok_or(Fault::Overflow)?;
            *cell = HistoryCell {
                walk: self.id,
                previous: self.head,
            };
            self.head = Some(head);
        }
        Ok(())
    }

    pub(super) fn pop(&mut self, cell: &HistoryCell) {
        self.head = cell.previous;
    }
}

pub(crate) struct Walk<'memory> {
    cells: &'memory mut [HistoryCell],
    marks: &'memory mut Marks,
}

impl Walk<'_> {
    pub(crate) fn contains(&self, index: usize) -> bool {
        self.marks.contains(self.cells, index)
    }

    pub(crate) fn schedule(&mut self, index: usize) -> Result<(), Error> {
        let cell = self.cells.get_mut(index).ok_or(Fault::Conflict)?;
        self.marks.schedule(cell, index)
    }

    pub(crate) fn pop(&mut self) -> Option<usize> {
        let index = self.marks.front()?;
        self.marks.pop(&self.cells[index]);
        Some(index)
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "assertions check the fallible history workspace lifecycle"
    )]

    use super::*;

    #[test]
    fn borrowed_walk_visits_shared_ancestors_once_and_reuses_after_wrap() -> Result<(), Error> {
        let mut cells = [HistoryCell::EMPTY; 4];
        let mut workspace = HistoryWorkspace::from_cells(&mut cells)?;
        assert!(matches!(
            workspace.start(5, 0),
            Err(Error::Protocol(Fault::Capacity))
        ));
        workspace.marks.id = u64::MAX - 1;
        {
            let mut walk = workspace.start(4, 0)?;
            assert_eq!(walk.pop(), Some(0));
            walk.schedule(1)?;
            walk.schedule(2)?;
            assert_eq!(walk.pop(), Some(2));
            walk.schedule(3)?;
            assert_eq!(walk.pop(), Some(3));
            assert_eq!(walk.pop(), Some(1));
            walk.schedule(3)?;
            assert_eq!(walk.pop(), None);
        }
        let mut walk = workspace.start(4, 3)?;
        assert_eq!(walk.pop(), Some(3));
        assert_eq!(walk.pop(), None);
        Ok(())
    }
}
