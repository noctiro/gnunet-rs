//! Active HTTP/3 requests and the connection's cumulative admission budget.
use gnunet_resources::{PackedEntry, PackedRound, PackedSlot, PackedSlots};
use gnunet_types::Error;

pub(super) struct Requests<T> {
    rows: PackedSlots<T>,
    remaining: u64,
}

impl<T> Requests<T> {
    pub(super) fn new(concurrent: usize, remaining: u64) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(concurrent)?,
            remaining,
        })
    }

    // Concurrency is backpressure; exhausting the lifetime budget refuses
    // the next admission rather than waiting for a slot that cannot help.
    pub(super) fn has_slot(&self) -> bool {
        !self.rows.is_full()
    }

    pub(super) fn reserve(&mut self) -> Result<Reservation<'_, T>, Error> {
        if self.remaining == 0 {
            return Err(Error::Capacity);
        }
        Ok(Reservation {
            entry: self.rows.reserve_entry()?,
            remaining: &mut self.remaining,
        })
    }

    pub(super) fn round_from(&self, offset: usize) -> PackedRound {
        self.rows.round_from(offset)
    }

    pub(super) fn next_in(&self, round: &mut PackedRound) -> Option<PackedSlot> {
        round.next(&self.rows)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        self.rows.get_mut(slot)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &T> {
        self.rows.values()
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.rows.values_mut()
    }

    pub(super) fn ordered_values(&self) -> impl Iterator<Item = &T> {
        self.rows.ordered_from(0).map(|(_, row)| row)
    }

    pub(super) fn first_matching_mut(
        &mut self,
        mut eligible: impl FnMut(&T) -> bool,
    ) -> Option<&mut T> {
        let slot = self
            .rows
            .ordered_from(0)
            .find_map(|(slot, row)| eligible(row).then_some(slot))?;
        self.rows.get_mut(slot)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Result<(), Error> {
        drop(
            self.rows
                .remove_retaining_initial_capacity(slot)
                .ok_or(Error::Stale)?,
        );
        self.rows.reclaim_sparse_capacity();
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
    }
}

/// A fallible reservation precedes moving any original stream into its owning row.
pub(super) struct Reservation<'table, T> {
    entry: PackedEntry<'table, T>,
    remaining: &'table mut u64,
}

impl<T> Reservation<'_, T> {
    pub(super) fn insert(self, row: T) -> PackedSlot {
        let slot = self.entry.insert(row);
        *self.remaining -= 1;
        slot
    }
}

#[cfg(test)]
mod tests {
    use super::Requests;
    use gnunet_types::Error;

    #[test]
    fn retiring_a_stream_returns_its_slot_but_not_its_request_budget() -> Result<(), Error> {
        let mut requests = Requests::new(2, 3)?;
        {
            let _canceled = requests.reserve()?;
        }
        let first = requests.reserve()?.insert(10);
        let second = requests.reserve()?.insert(20);
        assert!(!requests.has_slot());
        assert!(matches!(requests.reserve(), Err(Error::Capacity)));

        requests.remove(first)?;
        assert_eq!(requests.reserve()?.insert(30), first);
        assert_eq!(
            requests.ordered_values().copied().collect::<Vec<_>>(),
            [30, 20]
        );
        requests.remove(second)?;
        assert!(requests.has_slot());
        assert!(matches!(requests.reserve(), Err(Error::Capacity)));
        Ok(())
    }

    #[test]
    fn sparse_rounds_skip_vacancies_and_fallback_uses_the_lowest_slot() -> Result<(), Error> {
        let mut requests = Requests::new(6, 8)?;
        let older = requests.reserve()?.insert(10);
        let later = requests.reserve()?.insert(20);
        let middle = requests.reserve()?.insert(30);
        let last = requests.reserve()?.insert(40);
        requests.remove(older)?;
        requests.remove(middle)?;
        assert_eq!(requests.reserve()?.insert(50), older);

        // Churn has changed packed row order. Fallback response selection
        // still uses the lowest eligible slot, and a round wraps there once.
        assert_eq!(
            requests.first_matching_mut(|row| *row > 10).map(|row| *row),
            Some(50)
        );
        let mut round = requests.round_from(later.after());
        assert_eq!(requests.next_in(&mut round), Some(last));
        requests.remove(last)?;
        assert_eq!(requests.next_in(&mut round), Some(older));
        assert_eq!(requests.next_in(&mut round), Some(later));
        assert_eq!(requests.next_in(&mut round), None);
        Ok(())
    }
}
