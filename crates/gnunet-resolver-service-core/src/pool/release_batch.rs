//! Reversible pin decrements for an arbitrary number of live objects.

use super::{BlobId, BytePool, Slot};
use core::num::NonZeroU32;
use gnunet_types::Error;

/// Owns the pool's mutable borrow while decrements are reserved. Slots whose
/// last pin is reserved stay in the live list until publication.
pub(crate) struct ReleaseBatch<'a, 'storage, I: Iterator<Item = BlobId> + Clone> {
    pool: &'a mut BytePool<'storage>,
    ids: I,
    prepared: usize,
}

impl<'a, 'storage, I: Iterator<Item = BlobId> + Clone> ReleaseBatch<'a, 'storage, I> {
    pub(super) fn new(pool: &'a mut BytePool<'storage>, ids: I) -> Result<Self, Error> {
        let mut batch = Self {
            pool,
            ids,
            prepared: 0,
        };
        for id in batch.ids.clone() {
            let key = batch.pool.scope.key(id)?;
            let slots = batch.pool.slots.as_mut_slice();
            let index = key.index.slot();
            let slot = slots
                .get(index)
                .filter(|_| index < batch.pool.layout.issued);
            let Some(Slot::Live(mut live)) = slot.map(|slot| slot.0) else {
                return Err(Error::StaleGeneration);
            };
            if live.generation != key.generation {
                return Err(Error::StaleGeneration);
            }
            slots[index].0 = if let Some(pins) = NonZeroU32::new(live.pins.get() - 1) {
                live.pins = pins;
                Slot::Live(live)
            } else {
                for neighbor in [live.before, live.after].into_iter().flatten() {
                    if !slots.get(neighbor.slot()).is_some_and(|slot| {
                        matches!(slot.0, Slot::Live(_) | Slot::LastPinReserved(_))
                    }) {
                        return Err(Error::Malformed);
                    }
                }
                Slot::LastPinReserved(live)
            };
            batch.prepared += 1;
        }
        Ok(batch)
    }

    pub(crate) fn publish(mut self) {
        if self.prepared == 0 {
            return;
        }
        self.prepared = 0;
        let slots = self.pool.slots.as_mut_slice();
        let layout = &mut self.pool.layout;
        for id in self.ids.clone() {
            let index = id.key.index;
            if let Slot::LastPinReserved(live) = slots[index.slot()].0 {
                // An adjacent reservation is still linked until this pass unlinks it.
                let mut previous_end = 0;
                if let Some(before) = live.before
                    && let Some(link) = slots[before.slot()].0.linked_mut()
                {
                    link.after = live.after;
                    previous_end = link.span.range().end;
                }
                if let Some(after) = live.after
                    && let Some(link) = slots[after.slot()].0.linked_mut()
                {
                    link.before = live.before;
                }
                layout.unlink(live, previous_end);
                slots[index.slot()] = layout.reclaim(index, live.generation);
            }
        }
    }
}

impl<I: Iterator<Item = BlobId> + Clone> Drop for ReleaseBatch<'_, '_, I> {
    fn drop(&mut self) {
        if self.prepared == 0 {
            return;
        }
        let slots = self.pool.slots.as_mut_slice();
        for id in self.ids.clone().take(self.prepared) {
            let slot = &mut slots[id.key.index.slot()].0;
            match slot {
                Slot::LastPinReserved(live) => *slot = Slot::Live(*live),
                Slot::Live(live) => live.pins = live.pins.saturating_add(1),
                Slot::Free { .. } | Slot::Exhausted => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BytePool, Error};
    use crate::pool::BlobSlot;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert pin and generation authority across rollback and commit"
    )]
    fn failed_batch_restores_shared_pins_before_adjacent_final_releases() -> Result<(), Error> {
        let mut slots = [BlobSlot::EMPTY; 4];
        let mut storage = [0; 8];
        let mut pool = BytePool::new(&mut slots, &mut storage, 1)?;
        let a = pool.copy(b"ab")?;
        let b = pool.copy(b"cd")?;
        let c = pool.copy(b"ef")?;
        let d = pool.copy(b"gh")?;
        pool.retain(b)?;

        let result = pool.reserve_release_batch([a, b, c, b, b].into_iter());
        assert!(matches!(result, Err(Error::StaleGeneration)));
        drop(result);
        assert_eq!(pool.live_bytes(), 8);
        assert_eq!(pool.get(a)?, b"ab");
        assert_eq!(pool.get(b)?, b"cd");
        assert_eq!(pool.get(c)?, b"ef");

        pool.reserve_release_batch([c, b, d, b].into_iter())?
            .publish();
        assert_eq!(pool.live_bytes(), 2);
        assert_eq!(pool.get(a)?, b"ab");
        let reused = pool.copy(b"123456")?;
        assert_eq!(pool.get(reused)?, b"123456");
        for released in [b, c, d] {
            assert_eq!(pool.get(released), Err(Error::StaleGeneration));
        }
        Ok(())
    }
}
