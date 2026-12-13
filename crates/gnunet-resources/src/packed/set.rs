//! Ordered readiness for stable packed slots.

use super::{
    PackedSlot,
    order::{Order, WIDTH},
};
use core::fmt;
use gnunet_types::Error;

/// Membership for stable packed slots, with constant-time access to the first.
///
/// Reserve the slot during admission and remove it before allowing reuse.
/// Membership does not grant authority over the occupant of a slot.
pub struct PackedSlotSet {
    order: Order,
    first: Option<PackedSlot>,
    limit: u32,
}

impl fmt::Debug for PackedSlotSet {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("PackedSlotSet")
            .field("first", &self.first)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl PackedSlotSet {
    /// Set the slot limit without allocating storage.
    ///
    /// # Errors
    /// Refuses a limit outside the packed slot range.
    pub fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            order: Order::default(),
            first: None,
            limit: u32::try_from(limit).map_err(|_| Error::Capacity)?,
        })
    }

    /// Prepare membership storage before accepting a row at this slot.
    ///
    /// # Errors
    /// Refuses a slot outside the limit or a failed storage reservation.
    pub fn reserve(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let required = slot.0.get();
        if required > self.limit {
            return Err(Error::Capacity);
        }
        let prepared = self.order.prepared();
        if required > prepared {
            let capacity = prepared
                .saturating_mul(2)
                .max(WIDTH as u32)
                .max(required)
                .min(self.limit);
            self.order.reserve(capacity)?;
        }
        Ok(())
    }

    /// Test membership without searching for a later slot. Unreserved slots
    /// and slots beyond the set's limit are not members.
    #[must_use]
    pub fn contains(&self, slot: PackedSlot) -> bool {
        self.order.is_marked(slot.offset())
    }

    /// The smallest member, if any.
    #[must_use]
    pub const fn first(&self) -> Option<PackedSlot> {
        self.first
    }

    /// The smallest member at or after the given slot offset, if any.
    #[must_use]
    pub fn first_from(&self, offset: usize) -> Option<PackedSlot> {
        let first = self.first?;
        if offset <= first.offset() {
            return Some(first);
        }
        PackedSlot::from_offset(self.order.first_marked_from(offset)?)
    }

    /// Remove the first member at or after the cursor, wrapping once. Advance
    /// past the selected slot even if its owner immediately queues it again.
    /// Leave the caller's cursor unchanged when the set is empty.
    pub fn pop_rotating(&mut self, cursor: &mut usize) -> Option<PackedSlot> {
        let slot = self.first_from(*cursor).or(self.first)?;
        self.remove(slot);
        *cursor = slot.after();
        Some(slot)
    }

    /// Add a reserved slot without allocating. Repeated insertion is harmless.
    ///
    /// # Panics
    /// Panics if the slot has not been reserved or has since been reclaimed.
    pub fn insert_reserved(&mut self, slot: PackedSlot) {
        assert!(
            self.order.covers(slot.0.get() - 1),
            "packed set slot was not reserved"
        );
        self.order.mark(slot.offset());
        self.first = Some(self.first.map_or(slot, |first| first.min(slot)));
    }

    /// Remove a slot's membership without removing its reservation.
    pub fn remove(&mut self, slot: PackedSlot) {
        let Some(first) = self.first else { return };
        if slot < first || !self.order.covers(slot.0.get() - 1) {
            return;
        }
        self.order.unmark(slot.offset());
        if slot == first {
            self.first = self
                .order
                .first_marked_from(slot.after())
                .and_then(PackedSlot::from_offset);
        }
    }

    /// Trim spare storage, preserving existing reservations below `extent`.
    ///
    /// If any member is outside the range or the trim fails, keep the storage.
    pub fn reclaim(&mut self, extent: usize) {
        let prepared = self.order.prepared() as usize;
        if prepared > WIDTH
            && extent <= prepared / 4
            && self.order.first_marked_from(extent).is_none()
        {
            self.order.reclaim((extent * 2).max(WIDTH) as u32);
        }
    }

    /// Remove all members and release their reservations.
    pub fn clear(&mut self) {
        self.order = Order::default();
        self.first = None;
    }
}

#[cfg(test)]
mod tests {
    use super::{PackedSlot, PackedSlotSet, WIDTH};
    use gnunet_types::Error;

    #[test]
    fn rotating_pop_preserves_order_across_requeue_wrap_and_reclaim() -> Result<(), Error> {
        let near = PackedSlot::from_offset(0).ok_or(Error::Capacity)?;
        let far = PackedSlot::from_offset(WIDTH * WIDTH).ok_or(Error::Capacity)?;
        let mut waiting = PackedSlotSet::new(far.after())?;
        let mut cursor = 0;
        waiting.reserve(near)?;
        waiting.insert_reserved(near);
        assert!(waiting.contains(near));
        assert!(!waiting.contains(far));
        waiting.reserve(far)?;
        waiting.insert_reserved(far);
        assert!(waiting.contains(far));
        assert_eq!(waiting.pop_rotating(&mut cursor), Some(near));
        assert!(!waiting.contains(near));
        waiting.insert_reserved(near);
        assert_eq!(waiting.pop_rotating(&mut cursor), Some(far));
        waiting.reclaim(near.after());
        assert!(!waiting.contains(far));
        assert!(waiting.contains(near));
        assert_eq!(waiting.pop_rotating(&mut cursor), Some(near));
        assert_eq!(waiting.pop_rotating(&mut cursor), None);
        assert_eq!(cursor, near.after());
        Ok(())
    }

    #[test]
    fn first_crosses_empty_words_and_survives_reclaim() -> Result<(), Error> {
        let near = PackedSlot::from_offset(1).ok_or(Error::Capacity)?;
        let middle = PackedSlot::from_offset(WIDTH + 1).ok_or(Error::Capacity)?;
        let far = PackedSlot::from_offset(WIDTH * WIDTH + 1).ok_or(Error::Capacity)?;
        let mut ready = PackedSlotSet::new(far.after())?;
        ready.reserve(far)?;
        for slot in [far, middle, near, middle] {
            ready.insert_reserved(slot);
        }
        assert_eq!(ready.first(), Some(near));
        assert_eq!(ready.first_from(near.after()), Some(middle));
        assert_eq!(ready.first_from(middle.offset()), Some(middle));
        assert_eq!(ready.first_from(middle.after()), Some(far));
        assert_eq!(ready.first_from(far.after()), None);
        ready.remove(middle);
        ready.remove(near);
        ready.reclaim(near.after());
        assert_eq!(ready.first(), Some(far));
        ready.remove(far);
        ready.reclaim(near.after());
        ready.reserve(far)?;
        assert_eq!(ready.first(), None);
        ready.insert_reserved(near);
        assert_eq!(ready.first(), Some(near));
        ready.clear();
        assert_eq!(ready.first_from(0), None);
        Ok(())
    }
}
