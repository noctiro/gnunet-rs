//! Bounded payload storage for application MQ ingress and transmit windows.

use crate::payload::Payload;
use gnunet_types::{
    Error,
    slot_vacancies::{Cell, Vacancies},
};
#[cfg(feature = "alloc")]
use gnunet_wire::official::OwnedFrame;

/// One shared payload slot. The first slots reserve ingress for individual MQs;
/// the rest supply backing for local application send credits.
pub struct MessageSlot<'bytes> {
    bytes: Payload<'bytes>,
    occupied: bool,
    vacancy: Cell,
}

impl<'bytes> MessageSlot<'bytes> {
    /// Wrap empty fixed storage without allocation.
    #[must_use]
    pub const fn new(bytes: &'bytes mut [u8]) -> Self {
        Self {
            bytes: Payload::borrowed(bytes),
            occupied: false,
            vacancy: Cell::EMPTY,
        }
    }

    /// Reserve a logical slot and acquire backing only while it is occupied.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(limit: usize) -> Self {
        Self {
            bytes: Payload::lazy(limit),
            occupied: false,
            vacancy: Cell::EMPTY,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SourceSlot(u32);

impl SourceSlot {
    fn index(self) -> usize {
        self.0 as usize
    }
}

pub(super) struct Pool<'slots, 'bytes> {
    ingress: &'slots mut [MessageSlot<'bytes>],
    sources: &'slots mut [MessageSlot<'bytes>],
    vacancies: Vacancies,
    full_start: usize,
    free_full: usize,
}

impl<'slots, 'bytes> Pool<'slots, 'bytes> {
    pub(super) fn new(
        slots: &'slots mut [MessageSlot<'bytes>],
        clients: usize,
        channels: usize,
        remote_limit: usize,
        full_limit: usize,
    ) -> Result<Self, Error> {
        let (ingress, sources) = slots.split_at_mut(clients);
        u32::try_from(sources.len()).map_err(|_| Error::Capacity)?;
        let full = sources
            .iter()
            .filter(|slot| slot.bytes.limit() >= full_limit)
            .count();
        if full < channels || ingress.iter().any(|slot| slot.bytes.limit() < remote_limit) {
            return Err(Error::Capacity);
        }
        if ingress
            .iter()
            .chain(sources.iter())
            .any(|slot| slot.occupied)
        {
            return Err(Error::Conflict);
        }
        #[cfg(feature = "alloc")]
        for slot in ingress.iter_mut() {
            slot.bytes.use_ingress_storage();
        }
        // Source slots have no external address. Order them once for best fit.
        if !sources.is_sorted_by_key(|slot| slot.bytes.limit()) {
            sources.sort_unstable_by_key(|slot| slot.bytes.limit());
        }
        let full_start = sources.len() - full;
        let vacancies = Vacancies::new(sources, |slot| &mut slot.vacancy);
        Ok(Self {
            ingress,
            sources,
            vacancies,
            full_start,
            free_full: full,
        })
    }

    pub(super) fn select(&self, required: usize, keep_full: usize) -> Option<SourceSlot> {
        let start = if self.sources.first()?.bytes.limit() >= required {
            0
        } else {
            self.sources
                .partition_point(|slot| slot.bytes.limit() < required)
        };
        let index = self
            .vacancies
            .first_at_or_after(self.sources, start, |slot| &slot.vacancy)?;
        let slot = SourceSlot(index as u32);
        if self.is_full_size(slot) && self.free_full <= keep_full {
            return None;
        }
        Some(slot)
    }

    pub(super) fn is_full_size(&self, slot: SourceSlot) -> bool {
        slot.index() >= self.full_start
    }

    pub(super) fn has_full_size(&self, mut slots: impl Iterator<Item = SourceSlot>) -> bool {
        slots.any(|slot| self.is_full_size(slot))
    }

    pub(super) fn reserve(&mut self, slot: SourceSlot, required: usize) -> Result<(), Error> {
        let index = slot.index();
        let row = &mut self.sources[index];
        if row.occupied {
            return Err(Error::Conflict);
        }
        row.bytes.reserve_empty(required)?;
        row.occupied = true;
        self.vacancies
            .occupy(self.sources, index, |slot| &mut slot.vacancy);
        if self.is_full_size(slot) {
            self.free_full -= 1;
        }
        Ok(())
    }

    pub(super) fn release(&mut self, slot: SourceSlot) {
        let index = slot.index();
        let row = &mut self.sources[index];
        debug_assert!(row.occupied, "unowned CADET source slot {:?}", slot);
        row.bytes.clear();
        row.occupied = false;
        self.vacancies
            .release(self.sources, index, |slot| &mut slot.vacancy);
        if self.is_full_size(slot) {
            self.free_full += 1;
        }
    }

    pub(super) fn source(&self, slot: SourceSlot) -> &[u8] {
        self.sources[slot.index()].bytes.as_slice()
    }

    pub(super) fn source_mut(&mut self, slot: SourceSlot) -> &mut Payload<'bytes> {
        &mut self.sources[slot.index()].bytes
    }

    pub(super) fn store_ingress<T>(
        &mut self,
        client: usize,
        transfer: impl FnOnce(&mut Payload<'bytes>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let row = &mut self.ingress[client];
        if row.occupied {
            return Err(Error::Capacity);
        }
        let result = transfer(&mut row.bytes)?;
        row.occupied = true;
        Ok(result)
    }

    pub(super) fn ingress(&self, client: usize) -> &[u8] {
        self.ingress[client].bytes.as_slice()
    }

    #[cfg(feature = "alloc")]
    pub(super) fn take_ingress_frame(
        &mut self,
        client: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Option<OwnedFrame>, Error> {
        let row = &mut self.ingress[client];
        if !row.occupied {
            return Err(Error::StaleGeneration);
        }
        row.bytes.take_ingress_frame(encode)
    }

    pub(super) fn release_ingress(&mut self, client: usize) {
        let row = &mut self.ingress[client];
        debug_assert!(row.occupied, "unowned CADET ingress slot {client}");
        row.bytes.clear();
        row.occupied = false;
    }
}

#[cfg(test)]
mod tests {
    use super::{MessageSlot, Pool};
    use gnunet_types::Error;

    #[test]
    fn best_fit_preserves_the_last_full_buffers_for_unfunded_channels() -> Result<(), Error> {
        let mut ingress = [0; 32];
        let mut full_a = [0; 32];
        let mut full_b = [0; 32];
        let mut small = [0; 8];
        let mut medium = [0; 16];
        let mut tiny = [0; 2];
        let mut slots = [
            MessageSlot::new(&mut ingress),
            MessageSlot::new(&mut full_a),
            MessageSlot::new(&mut small),
            MessageSlot::new(&mut full_b),
            MessageSlot::new(&mut medium),
            MessageSlot::new(&mut tiny),
        ];
        let mut pool = Pool::new(&mut slots, 1, 2, 32, 32)?;
        let small = pool.select(6, 2).ok_or(Error::NotFound)?;
        assert_eq!(pool.reserve(small, 9), Err(Error::Capacity));
        assert_eq!(pool.select(6, 2), Some(small));
        pool.reserve(small, 6)?;
        let medium = pool.select(6, 2).ok_or(Error::NotFound)?;
        assert_eq!(pool.source_mut(medium).limit(), 16);
        pool.reserve(medium, 6)?;
        assert_eq!(pool.select(6, 2), None);

        let full = pool.select(32, 1).ok_or(Error::NotFound)?;
        pool.reserve(full, 32)?;
        pool.release(small);
        assert_eq!(pool.select(8, 1), Some(small));
        assert_eq!(pool.select(9, 1), None);
        pool.release(medium);
        assert_eq!(pool.select(9, 1), Some(medium));
        pool.release(full);
        assert_eq!(pool.select(32, 1), Some(full));
        Ok(())
    }
}
