//! Stable pending slots ordered by admission with one timeout per class.

use gnunet_types::Error;
use std::{num::NonZeroUsize, time::Duration};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::coordinator) struct Ticket(NonZeroUsize);

impl Ticket {
    fn index(self) -> usize {
        self.0.get() - 1
    }
}

struct Pending<T> {
    at: Instant,
    value: T,
    previous: Option<Ticket>,
    next: Option<Ticket>,
}

enum Slot<T> {
    Free(Option<Ticket>),
    Pending(Pending<T>),
}

pub(super) struct Timeline<T> {
    slots: Vec<Slot<T>>,
    free: Option<Ticket>,
    first: Option<Ticket>,
    last: Option<Ticket>,
    len: usize,
    timeout: Duration,
}

impl<T> Timeline<T> {
    pub(super) const fn new(timeout: Duration) -> Self {
        Self {
            slots: Vec::new(),
            free: None,
            first: None,
            last: None,
            len: 0,
            timeout,
        }
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        if self.free.is_none() {
            self.slots.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    pub(super) fn insert(&mut self, value: T) -> Result<Ticket, Error> {
        self.reserve()?;
        let at = Instant::now()
            .checked_add(self.timeout)
            .ok_or(Error::Overflow)?;
        let pending = Slot::Pending(Pending {
            at,
            value,
            previous: self.last,
            next: None,
        });
        let ticket = if let Some(ticket) = self.free {
            let slot = &mut self.slots[ticket.index()];
            let Slot::Free(next) = *slot else {
                return Err(Error::Conflict);
            };
            self.free = next;
            *slot = pending;
            ticket
        } else {
            let ticket = Ticket(NonZeroUsize::new(self.slots.len() + 1).ok_or(Error::Overflow)?);
            self.slots.push(pending);
            ticket
        };
        if let Some(last) = self.last {
            self.pending_mut(last).ok_or(Error::Conflict)?.next = Some(ticket);
        } else {
            self.first = Some(ticket);
        }
        self.last = Some(ticket);
        self.len += 1;
        Ok(ticket)
    }

    pub(super) fn remove(&mut self, ticket: Ticket) -> Result<(), Error> {
        let slot = self
            .slots
            .get_mut(ticket.index())
            .ok_or(Error::StaleGeneration)?;
        let Slot::Pending(pending) = slot else {
            return Err(Error::StaleGeneration);
        };
        let (previous, next) = (pending.previous, pending.next);
        *slot = Slot::Free(self.free);
        self.free = Some(ticket);
        self.len -= 1;
        if let Some(previous) = previous {
            self.pending_mut(previous).ok_or(Error::Conflict)?.next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            self.pending_mut(next).ok_or(Error::Conflict)?.previous = previous;
        } else {
            self.last = previous;
        }
        Ok(())
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn first(&self) -> Option<Ticket> {
        self.first
    }

    pub(super) fn next(&self, ticket: Ticket) -> Option<Ticket> {
        self.pending(ticket)?.next
    }

    pub(super) fn earliest(&self) -> Option<Instant> {
        self.deadline(self.first?)
    }

    pub(super) fn deadline(&self, ticket: Ticket) -> Option<Instant> {
        Some(self.pending(ticket)?.at)
    }

    pub(super) fn get(&self, ticket: Ticket) -> Option<&T> {
        Some(&self.pending(ticket)?.value)
    }

    pub(super) fn get_mut(&mut self, ticket: Ticket) -> Option<&mut T> {
        Some(&mut self.pending_mut(ticket)?.value)
    }

    fn pending(&self, ticket: Ticket) -> Option<&Pending<T>> {
        let Slot::Pending(pending) = self.slots.get(ticket.index())? else {
            return None;
        };
        Some(pending)
    }

    fn pending_mut(&mut self, ticket: Ticket) -> Option<&mut Pending<T>> {
        let Slot::Pending(pending) = self.slots.get_mut(ticket.index())? else {
            return None;
        };
        Some(pending)
    }
}
