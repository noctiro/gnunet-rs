//! Stable request slots allocated as HTTP/3 streams are admitted.
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;

pub(super) struct Requests<T> {
    slots: Vec<Option<T>>,
    concurrent: usize,
    remaining: u64,
}

impl<T> Requests<T> {
    pub(super) fn new(concurrent: usize, remaining: u64) -> Result<Self, Error> {
        validate_array_capacity::<Option<T>>(concurrent)?;
        Ok(Self {
            slots: Vec::new(),
            concurrent,
            remaining,
        })
    }

    pub(super) fn has_slot(&self) -> bool {
        self.slots.len() < self.concurrent || self.slots.iter().any(Option::is_none)
    }

    pub(super) fn reserve(&mut self) -> Result<Reservation<'_, T>, Error> {
        if self.remaining == 0 {
            return Err(Error::Capacity);
        }
        let slot = if let Some(index) = self.slots.iter().position(Option::is_none) {
            Destination::Vacant(&mut self.slots[index])
        } else {
            try_reserve_bounded(&mut self.slots, self.concurrent, 1)?;
            Destination::Append(&mut self.slots)
        };
        Ok(Reservation {
            slot,
            remaining: &mut self.remaining,
        })
    }

    pub(super) fn extent(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(super) fn get(&self, slot: usize) -> Option<&T> {
        self.slots.get(slot)?.as_ref()
    }

    pub(super) fn get_mut(&mut self, slot: usize) -> Option<&mut T> {
        self.slots.get_mut(slot)?.as_mut()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().flatten()
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots.iter_mut().flatten()
    }

    pub(super) fn remove(&mut self, slot: usize) -> Result<(), Error> {
        drop(
            self.slots
                .get_mut(slot)
                .and_then(Option::take)
                .ok_or(Error::Stale)?,
        );
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.slots.clear();
    }
}

enum Destination<'table, T> {
    Vacant(&'table mut Option<T>),
    Append(&'table mut Vec<Option<T>>),
}

/// A fallible reservation precedes moving any original stream into its owning row.
pub(super) struct Reservation<'table, T> {
    slot: Destination<'table, T>,
    remaining: &'table mut u64,
}

impl<T> Reservation<'_, T> {
    pub(super) fn insert(self, row: T) {
        match self.slot {
            Destination::Vacant(slot) => *slot = Some(row),
            Destination::Append(slots) => slots.push(Some(row)),
        }
        *self.remaining -= 1;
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
        requests.reserve()?.insert(10);
        requests.reserve()?.insert(20);
        if requests.has_slot() || !matches!(requests.reserve(), Err(Error::Capacity)) {
            return Err(Error::Conflict);
        }
        requests.remove(0)?;
        requests.reserve()?.insert(30);
        if requests.get(1) != Some(&20) || requests.get(0) != Some(&30) {
            return Err(Error::Stale);
        }
        requests.remove(1)?;
        if !requests.has_slot() || !matches!(requests.reserve(), Err(Error::Capacity)) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
