//! Bounded ordinary effects and reservations for atomic publication.

use super::{EffectSlot, InFlight, LookupId, StoredEffect};
use crate::storage::BoundedStorage;
use gnunet_types::Error;

pub(super) struct Effects<'storage> {
    slots: BoundedStorage<'storage, EffectSlot>,
    used: usize,
}

impl PartialEq for Effects<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.capacity() == other.capacity() && self.pending() == other.pending()
    }
}

impl Eq for Effects<'_> {}

impl<'storage> Effects<'storage> {
    pub(super) fn new(mut slots: BoundedStorage<'storage, EffectSlot>) -> Result<Self, Error> {
        slots.validate_capacity()?;
        if slots.capacity() == 0 {
            return Err(Error::Capacity);
        }
        slots.reset(EffectSlot::EMPTY);
        Ok(Self { slots, used: 0 })
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub(super) const fn len(&self) -> usize {
        self.used
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub(super) fn is_full(&self) -> bool {
        self.used == self.capacity()
    }

    fn pending(&self) -> &[EffectSlot] {
        &self.slots.as_slice()[..self.used]
    }

    fn slot_at<'a>(
        slots: &'a mut BoundedStorage<'_, EffectSlot>,
        index: usize,
    ) -> Result<&'a mut EffectSlot, Error> {
        if index >= slots.as_slice().len() {
            slots.prepare(index + 1, EffectSlot::EMPTY)?;
        }
        Ok(&mut slots.as_mut_slice()[index])
    }

    pub(super) fn reserve(&mut self) -> Result<ReservedEffect<'_>, Error> {
        let slot = Self::slot_at(&mut self.slots, self.used)?;
        Ok(ReservedEffect {
            slot,
            used: &mut self.used,
        })
    }

    pub(super) fn reserve_tail(
        &mut self,
        queued: Option<LookupId>,
    ) -> Result<ReservedTail<'_>, Error> {
        let Some(lookup) = queued else {
            return Ok(ReservedTail(TailPlacement::Append(self.reserve()?)));
        };
        let start = self
            .position(|effect| effect.query_lookup() == Some(lookup))
            .ok_or(Error::Malformed)?;
        Ok(ReservedTail(TailPlacement::ReplaceStart(
            &mut self.slots.as_mut_slice()[start..self.used],
        )))
    }

    pub(super) fn batch(&mut self) -> EffectBatch<'_, 'storage> {
        let end = self.used;
        EffectBatch { queue: self, end }
    }

    pub(super) fn push(&mut self, effect: StoredEffect) -> Result<(), Error> {
        self.reserve()?.publish(effect);
        Ok(())
    }

    pub(super) fn position(
        &self,
        mut eligible: impl FnMut(&StoredEffect) -> bool,
    ) -> Option<usize> {
        self.pending()
            .iter()
            .position(|slot| slot.value.as_ref().is_some_and(&mut eligible))
    }

    pub(super) fn including_lease<'a>(
        &'a self,
        current: &'a Option<InFlight>,
    ) -> impl Iterator<Item = &'a StoredEffect> + Clone {
        self.pending()
            .iter()
            .filter_map(|slot| slot.value.as_ref())
            .chain(current.iter().map(|lease| &lease.effect))
    }

    pub(super) fn remove(&mut self, index: usize) -> Option<StoredEffect> {
        let pending = &mut self.slots.as_mut_slice()[..self.used];
        let effect = pending.get(index)?.value?;
        pending.copy_within(index + 1.., index);
        self.used -= 1;
        pending[self.used] = EffectSlot::EMPTY;
        Some(effect)
    }

    pub(super) fn pop(&mut self) -> Option<StoredEffect> {
        self.remove(self.used.checked_sub(1)?)
    }

    pub(super) fn discard(
        &mut self,
        current: &mut Option<InFlight>,
        mut matches: impl FnMut(&StoredEffect) -> bool,
    ) {
        let pending = &mut self.slots.as_mut_slice()[..self.used];
        let mut kept = 0;
        for read in 0..pending.len() {
            if pending[read]
                .value
                .as_ref()
                .is_some_and(|effect| !matches(effect))
            {
                if kept != read {
                    pending[kept] = pending[read];
                }
                kept += 1;
            }
        }
        pending[kept..].fill(EffectSlot::EMPTY);
        self.used = kept;
        if current.as_ref().is_some_and(|lease| matches(&lease.effect)) {
            *current = None;
        }
    }

    pub(super) fn clear(&mut self) {
        self.slots.as_mut_slice()[..self.used].fill(EffectSlot::EMPTY);
        self.used = 0;
    }

    pub(super) fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        self.slots.prepare(other.used, EffectSlot::EMPTY)?;
        copy_pending(
            self.slots.as_mut_slice(),
            self.used,
            other.pending(),
            EffectSlot::EMPTY,
        );
        self.used = other.used;
        Ok(())
    }
}

pub(super) fn copy_pending<T: Copy>(target: &mut [T], previous: usize, pending: &[T], empty: T) {
    let (head, tail) = target.split_at_mut(pending.len());
    head.copy_from_slice(pending);
    tail[..previous.saturating_sub(pending.len())].fill(empty);
}

pub(super) struct ReservedEffect<'a> {
    slot: &'a mut EffectSlot,
    used: &'a mut usize,
}

impl ReservedEffect<'_> {
    pub(super) fn publish(self, effect: StoredEffect) {
        self.slot.value = Some(effect);
        *self.used += 1;
    }
}

enum TailPlacement<'a> {
    Append(ReservedEffect<'a>),
    ReplaceStart(&'a mut [EffectSlot]),
}

/// Reserve the tail, reclaiming a queued start's slot if the lookup owns one.
pub(super) struct ReservedTail<'a>(TailPlacement<'a>);

impl ReservedTail<'_> {
    pub(super) fn removed(&self) -> Option<StoredEffect> {
        match &self.0 {
            TailPlacement::Append(_) => None,
            TailPlacement::ReplaceStart(tail) => tail[0].value,
        }
    }

    pub(super) fn publish(self, effect: StoredEffect) {
        match self.0 {
            TailPlacement::Append(reserved) => reserved.publish(effect),
            TailPlacement::ReplaceStart(tail) => {
                // Keep surviving effects in order. Only the last slot is reused.
                let last = tail.len() - 1;
                tail.copy_within(1.., 0);
                tail[last].value = Some(effect);
            }
        }
    }
}

pub(super) struct EffectBatch<'a, 'storage> {
    queue: &'a mut Effects<'storage>,
    end: usize,
}

impl EffectBatch<'_, '_> {
    pub(super) fn push(&mut self, effect: StoredEffect) -> Result<(), Error> {
        Effects::slot_at(&mut self.queue.slots, self.end)?.value = Some(effect);
        self.end += 1;
        Ok(())
    }

    pub(super) fn pending(&self) -> impl Iterator<Item = StoredEffect> + Clone + '_ {
        self.queue.slots.as_slice()[self.queue.used..self.end]
            .iter()
            .filter_map(|slot| slot.value)
    }

    pub(super) fn publish(self) {
        self.queue.used = self.end;
    }
}

impl Drop for EffectBatch<'_, '_> {
    fn drop(&mut self) {
        self.queue.slots.as_mut_slice()[self.queue.used..self.end].fill(EffectSlot::EMPTY);
    }
}
