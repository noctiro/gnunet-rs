//! Stable metadata slots with bounded owned growth or caller-owned storage.

use super::{EntryCell, Table, VacantSlot};
use crate::{
    Error, Slot,
    storage::{Backing, RetainedBudget},
};
use core::{mem::size_of, num::NonZeroU64};
use gnunet_types::Error as Fault;
#[cfg(feature = "alloc")]
use {
    super::{ExtendedSlot, initial_key},
    alloc::vec::Vec,
};

pub(crate) trait EmptyCell: Sized {
    fn empty_cell() -> Self;
}

struct BorrowedCells<'id, C: EmptyCell>(&'id mut [C]);

impl<'id, C: EmptyCell> BorrowedCells<'id, C> {
    fn into_clean_cells(mut self) -> &'id mut [C] {
        let cells = core::mem::take(&mut self.0);
        cells.fill_with(C::empty_cell);
        cells
    }
}

impl<C: EmptyCell> AsRef<[C]> for BorrowedCells<'_, C> {
    fn as_ref(&self) -> &[C] {
        self.0
    }
}

impl<C: EmptyCell> AsMut<[C]> for BorrowedCells<'_, C> {
    fn as_mut(&mut self) -> &mut [C] {
        self.0
    }
}

impl<C: EmptyCell> Drop for BorrowedCells<'_, C> {
    fn drop(&mut self) {
        self.0.fill_with(C::empty_cell);
    }
}

type Cells<'id, C> = Backing<C, BorrowedCells<'id, C>>;

pub(crate) struct BoundedTable<'id, T, C: EmptyCell> {
    slots: Table<T, Cells<'id, C>, C>,
    maximum: usize,
}

pub(crate) struct SlotAdmission<'table, 'id, T, C: EmptyCell> {
    slot: AdmissionSlot<'table, 'id, T, C>,
    bytes: usize,
}

/// Coordinate and minimum growth charge before admission. The staged vacancy
/// supplies the exact key to check before publishing related table entries.
pub(crate) struct SlotPlan {
    pub key: Slot,
    pub minimum_bytes: usize,
}

enum AdmissionSlot<'table, 'id, T, C: EmptyCell> {
    Existing(
        VacantSlot<'table, T>,
        core::marker::PhantomData<(&'id (), C)>,
    ),
    #[cfg(feature = "alloc")]
    Extended(ExtendedSlot<'table, T, Cells<'id, C>, C>),
}

impl<T, C: EntryCell<T> + EmptyCell> SlotAdmission<'_, '_, T, C> {
    pub fn key(&self) -> Slot {
        match &self.slot {
            AdmissionSlot::Existing(slot, _) => slot.key(),
            #[cfg(feature = "alloc")]
            AdmissionSlot::Extended(slot) => slot.key(),
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn insert(self, row: T) -> Slot {
        match self.slot {
            AdmissionSlot::Existing(slot, _) => slot.insert(row),
            #[cfg(feature = "alloc")]
            AdmissionSlot::Extended(slot) => slot.insert(row),
        }
    }

    /// Tables with a persisted generation clock can supply a fresher key than
    /// the local vacancy's generation, even when restoring sparse backing.
    pub fn insert_with_generation(self, generation: NonZeroU64, row: T) -> Slot {
        match self.slot {
            AdmissionSlot::Existing(slot, _) => slot.insert_with_generation(generation, row),
            #[cfg(feature = "alloc")]
            AdmissionSlot::Extended(slot) => slot.insert_with_generation(generation, row),
        }
    }
}

impl<'id, T, C: EntryCell<T> + EmptyCell> BoundedTable<'id, T, C> {
    #[cfg(feature = "alloc")]
    pub fn owned(maximum: usize) -> Self {
        Self {
            slots: Table::start(Backing::Owned(Vec::new())),
            maximum,
        }
    }

    #[cfg(feature = "alloc")]
    fn owned_cells(count: usize) -> Result<Cells<'id, C>, Error> {
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        cells.resize_with(count, C::empty_cell);
        Ok(Backing::Owned(cells))
    }

    pub fn fixed(cells: &'id mut [C]) -> Self {
        cells.fill_with(C::empty_cell);
        let maximum = cells.len();
        Self {
            slots: Table::start(Backing::fixed(BorrowedCells(cells))),
            maximum,
        }
    }

    pub fn maximum(&self) -> usize {
        self.maximum
    }

    pub fn backed_slots(&self) -> usize {
        self.slots.limit()
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn get(&self, slot: Slot) -> Result<&T, Error> {
        self.slots.get(slot)
    }

    pub fn get_mut(&mut self, slot: Slot) -> Result<&mut T, Error> {
        self.slots.get_mut(slot)
    }

    pub fn iter(&self) -> impl Iterator<Item = (Slot, &T)> {
        self.slots.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Slot, &mut T)> {
        self.slots.iter_mut()
    }

    pub fn slot_at(&self, index: usize) -> Option<Slot> {
        self.slots.slot_at(index)
    }

    pub fn remove(&mut self, slot: Slot) -> Result<T, Error> {
        self.slots.remove(slot)
    }

    pub fn bytes(&self) -> Result<usize, Error> {
        Self::required_bytes(self.slots.storage().capacity())
    }

    pub fn required_bytes(count: usize) -> Result<usize, Error> {
        count
            .checked_mul(size_of::<C>())
            .ok_or_else(|| Fault::Overflow.into())
    }

    #[cfg(feature = "alloc")]
    fn growth(&self, minimum: usize, budget: usize) -> Result<(Cells<'id, C>, usize), Error> {
        if !matches!(self.slots.storage(), Backing::Owned(_)) {
            return Err(Fault::Capacity.into());
        }
        let before = self.bytes()?;
        let affordable = before
            .saturating_add(budget)
            .checked_div(size_of::<C>())
            .ok_or(Fault::Conflict)?;
        let count = self
            .backed_slots()
            .saturating_mul(2)
            .max(minimum)
            .min(self.maximum);
        let count = count.min(affordable);
        if count < minimum {
            return Err(Fault::Capacity.into());
        }
        let cells = Self::owned_cells(count)?;
        let bytes = Self::required_bytes(cells.capacity())?
            .checked_sub(before)
            .ok_or(Fault::Conflict)?;
        if bytes > budget {
            return Err(Fault::Capacity.into());
        }
        Ok((cells, bytes))
    }

    fn next_key(&self) -> Result<Slot, Error> {
        match self.slots.next_key() {
            Ok(key) => Ok(key),
            #[cfg(feature = "alloc")]
            Err(Error::Protocol(Fault::Capacity)) if self.backed_slots() < self.maximum => {
                Ok(initial_key(self.backed_slots()))
            }
            Err(error) => Err(error),
        }
    }

    pub fn plan_slot(&self) -> Result<SlotPlan, Error> {
        let key = self.next_key()?;
        let minimum_bytes = if key.index < self.backed_slots() {
            0
        } else {
            Self::required_bytes(key.index + 1)?.saturating_sub(self.bytes()?)
        };
        Ok(SlotPlan { key, minimum_bytes })
    }

    /// Set aside the minimum slot cost before preparing the row's own allocations.
    pub fn minimum_slot_bytes(&self) -> Result<usize, Error> {
        Ok(self.plan_slot()?.minimum_bytes)
    }

    pub fn prepare_admission(
        &mut self,
        budget: usize,
    ) -> Result<SlotAdmission<'_, 'id, T, C>, Error> {
        #[cfg(feature = "alloc")]
        {
            let key = self.next_key()?;
            if key.index == self.backed_slots() {
                let (cells, bytes) = self.growth(key.index + 1, budget)?;
                return Ok(SlotAdmission {
                    slot: AdmissionSlot::Extended(self.slots.extended_slot(cells)?),
                    bytes,
                });
            }
        }
        #[cfg(not(feature = "alloc"))]
        let _ = budget;
        Ok(SlotAdmission {
            slot: AdmissionSlot::Existing(self.slots.vacant()?, core::marker::PhantomData),
            bytes: 0,
        })
    }

    pub fn admit(&mut self, row: T, budget: &mut RetainedBudget<'_>) -> Result<Slot, Error> {
        let admission = self.prepare_admission(budget.remaining())?;
        budget.charge(admission.bytes())?;
        Ok(admission.insert(row))
    }

    pub fn reserve_restore(&mut self, minimum: usize, budget: usize) -> Result<usize, Error> {
        if minimum <= self.backed_slots() {
            return Ok(0);
        }
        #[cfg(feature = "alloc")]
        {
            let (cells, bytes) = self.growth(minimum, budget)?;
            self.slots.extend_restore(cells)?;
            Ok(bytes)
        }
        #[cfg(not(feature = "alloc"))]
        {
            let _ = budget;
            Err(Fault::Capacity.into())
        }
    }

    pub fn restore_entry(&mut self, index: usize, generation: u64, row: T) -> Result<(), Error> {
        self.slots.restore_entry(index, generation, row)
    }

    pub fn finish_restore(&mut self) {
        self.slots.finish_restore();
    }

    pub fn into_fixed_cells(self) -> Option<&'id mut [C]> {
        self.slots
            .into_storage()
            .into_fixed()
            .map(BorrowedCells::into_clean_cells)
    }
}
