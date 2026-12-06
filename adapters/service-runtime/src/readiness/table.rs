//! Packed source ownership and source-specific native wake registration.

use super::ReadySlots;
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error;
use std::task::Waker;

/// Packed native sources with generation-safe wake registration. An enclosing
/// owner can attach independent key indexes to the same stable slots.
pub struct ReadySources<T> {
    rows: PackedSlots<T>,
    ready: ReadySlots,
}

impl<T> ReadySources<T> {
    /// Set the source limit without reserving source rows.
    pub fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
        })
    }

    /// Reserve a slot, build its owner and enable its first readiness poll.
    ///
    /// # Errors
    /// A failed reservation or constructor admits no source.
    pub fn insert(
        &mut self,
        build: impl FnOnce(PackedSlot) -> Result<T, Error>,
    ) -> Result<PackedSlot, Error> {
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        // The constructor cannot publish the waker, and polling the table
        // requires a separate borrow. Schedule the initial poll at registration.
        drop(self.ready.register(slot.offset())?);
        let pending = PendingRegistration::new(&self.ready, slot);
        let slot = entry.insert(build(slot)?);
        pending.commit();
        Ok(slot)
    }

    /// Construct a source that also shares its original waker with a producer.
    /// The owner can poll the source once its row is installed.
    ///
    /// # Errors
    /// A failed reservation or constructor admits no source. Any waker kept
    /// by a failed constructor is invalidated before the slot is reused.
    pub fn insert_with_waker(
        &mut self,
        build: impl FnOnce(PackedSlot, Waker) -> Result<T, Error>,
    ) -> Result<PackedSlot, Error> {
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        let waker = self.ready.register_parked(slot.offset())?;
        let pending = PendingRegistration::new(&self.ready, slot);
        let slot = entry.insert(build(slot, waker)?);
        pending.commit();
        self.ready.schedule(slot.offset());
        Ok(slot)
    }

    /// Invalidate the original wake registration before the slot can be reused.
    pub fn remove(&mut self, slot: PackedSlot) -> Option<T> {
        let value = self.rows.remove(slot)?;
        self.ready.remove(slot.offset());
        self.rows.reclaim_sparse_capacity();
        Some(value)
    }

    /// Retire every source and invalidate its original waker.
    pub fn clear(&mut self) {
        self.ready.clear();
        self.rows.clear();
    }

    /// Borrow the source table for keyed lookups or side indexes.
    pub fn rows(&self) -> &PackedSlots<T> {
        &self.rows
    }

    /// Borrow a live source without changing its registration.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        self.rows.get_mut(slot)
    }

    /// Borrow live values without changing their registrations.
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.rows.values_mut()
    }

    /// Register the caller's wake target and begin a turn over ready sources.
    pub fn begin(&self, owner: &Waker) -> bool {
        !self.rows.is_empty() && self.ready.begin(owner)
    }

    /// Take the next ready source in this turn and its original source waker.
    pub fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        let (offset, waker) = self.ready.pop_with_waker()?;
        Some((PackedSlot::from_offset(offset)?, waker))
    }

    /// Whether any source is queued, including wakes during the current turn.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.ready.is_pending()
    }

    /// Queue another poll of a live source after local work or changed interest.
    pub fn schedule(&self, slot: PackedSlot) {
        self.ready.schedule(slot.offset());
    }

    /// Queue every live source after a service-wide transition.
    pub fn schedule_all(&self) {
        self.ready.schedule_all();
    }
}

struct PendingRegistration<'a> {
    ready: &'a ReadySlots,
    slot: Option<PackedSlot>,
}

impl<'a> PendingRegistration<'a> {
    fn new(ready: &'a ReadySlots, slot: PackedSlot) -> Self {
        Self {
            ready,
            slot: Some(slot),
        }
    }

    fn commit(mut self) {
        self.slot = None;
    }
}

impl Drop for PendingRegistration<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            self.ready.remove(slot.offset());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ReadySources, Waker};

    #[test]
    fn failed_local_admission_releases_the_ready_slot() -> Result<(), Error> {
        let mut sources = ReadySources::new(1)?;
        let first = sources.insert(|_| Err(Error::InvalidInput));
        assert_eq!(first, Err(Error::InvalidInput));
        assert!(!sources.has_ready());

        let slot = sources.insert(Ok)?;
        assert!(sources.begin(Waker::noop()));
        assert_eq!(sources.next_ready().map(|(ready, _)| ready), Some(slot));
        assert!(!sources.has_ready());
        Ok(())
    }

    #[test]
    fn rejected_source_cannot_wake_its_replacement() -> Result<(), Error> {
        let mut sources = ReadySources::new(1)?;
        let mut stale = None;
        assert_eq!(
            sources.insert_with_waker(|_, waker| {
                stale = Some(waker);
                Err(Error::InvalidInput)
            }),
            Err(Error::InvalidInput)
        );
        assert!(!sources.has_ready());

        let slot = sources.insert_with_waker(|_, waker| Ok(waker))?;
        assert!(sources.begin(Waker::noop()));
        assert_eq!(sources.next_ready().map(|(ready, _)| ready), Some(slot));
        stale.ok_or(Error::Stale)?.wake();
        assert!(!sources.has_ready());

        sources.rows().get(slot).ok_or(Error::Stale)?.wake_by_ref();
        assert!(sources.begin(Waker::noop()));
        let (_, wake) = sources.next_ready().ok_or(Error::Stale)?;
        sources.clear();
        wake.wake();
        assert!(!sources.has_ready());
        Ok(())
    }
}
