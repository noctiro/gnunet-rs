//! Reserved caller slabs or a bounded table containing only live rows.
#[cfg(feature = "alloc")]
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error;

pub(super) trait Row {
    #[cfg(feature = "alloc")]
    fn lazy(bytes: usize) -> Self;
    fn reset(&mut self);
}

pub(super) enum Slots<'a, T> {
    Fixed(&'a mut [T]),
    #[cfg(feature = "alloc")]
    Growing {
        rows: PackedSlots<T>,
        bytes: usize,
    },
}

impl<T: Row> Slots<'_, T> {
    #[cfg(feature = "alloc")]
    pub(super) fn growing(limit: usize, bytes: usize) -> Result<Self, Error> {
        Ok(Self::Growing {
            rows: PackedSlots::new(limit)?,
            bytes,
        })
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Fixed(rows) => rows.len(),
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => rows.limit(),
        }
    }

    pub(super) fn get(&self, index: usize) -> Option<&T> {
        match self {
            Self::Fixed(rows) => rows.get(index),
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => rows.get(PackedSlot::from_offset(index)?),
        }
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        match self {
            Self::Fixed(rows) => rows.get_mut(index),
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => rows.get_mut(PackedSlot::from_offset(index)?),
        }
    }

    pub(super) fn row(&self, index: usize) -> Result<&T, Error> {
        self.get(index).ok_or(Error::StaleGeneration)
    }

    pub(super) fn row_mut(&mut self, index: usize) -> Result<&mut T, Error> {
        self.get_mut(index).ok_or(Error::StaleGeneration)
    }

    pub(super) fn admit(
        &mut self,
        available: impl Fn(&T) -> bool,
        initialize: impl FnOnce(usize, &mut T) -> Result<(), Error>,
    ) -> Result<usize, Error> {
        match self {
            Self::Fixed(rows) => {
                let index = rows.iter().position(available).ok_or(Error::Capacity)?;
                initialize(index, &mut rows[index])?;
                Ok(index)
            }
            #[cfg(feature = "alloc")]
            Self::Growing { rows, bytes } => {
                let mut row = T::lazy(*bytes);
                if !available(&row) {
                    return Err(Error::Capacity);
                }
                let entry = rows.reserve_entry()?;
                initialize(entry.slot().offset(), &mut row)?;
                Ok(entry.insert(row).offset())
            }
        }
    }

    pub(super) fn retire(&mut self, index: usize) -> Result<(), Error> {
        match self {
            Self::Fixed(rows) => rows.get_mut(index).ok_or(Error::StaleGeneration)?.reset(),
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => {
                let slot = PackedSlot::from_offset(index).ok_or(Error::StaleGeneration)?;
                rows.remove(slot).ok_or(Error::StaleGeneration)?;
                rows.reclaim_sparse_capacity();
            }
        }
        Ok(())
    }
}
