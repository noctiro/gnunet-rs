//! Native lookup ownership, readiness and delivery to the core.

mod schedule;

use super::{Answer, Flight, Outcome, SystemDns, native};
use gnunet_dns::Idna;
use gnunet_resolver_service_core::owner::{LookupId, SystemAnswer, SystemQuery};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::{Error, MonoInstant};
use schedule::Schedule;
use std::{
    collections::HashMap,
    io,
    task::{Context, Poll, Waker},
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Delivery {
    Blocked,
    Available,
}

struct Row<R> {
    lookup: LookupId,
    flight: Flight<R>,
    // Present only while the original native operations can wake this row.
    wake: Option<Waker>,
}

pub(crate) struct Queries<R = native::Request> {
    rows: PackedSlots<Row<R>>,
    // Core slot numbers can be sparse. Translate only the indices we own.
    by_lookup: HashMap<u32, PackedSlot>,
    ready: ReadySlots,
    schedule: Schedule,
    lease: Option<PackedSlot>,
}

pub(crate) struct Completed<'a> {
    lookup: LookupId,
    answers: &'a [Vec<Answer>; 2],
    failed: bool,
}

impl Completed<'_> {
    pub(crate) fn lookup(&self) -> LookupId {
        self.lookup
    }

    pub(crate) fn failed(&self) -> bool {
        self.failed
    }

    pub(crate) fn answers(&self) -> impl Iterator<Item = SystemAnswer<'_>> {
        self.answers.iter().flatten().map(Answer::as_core)
    }

    pub(crate) fn answer_count(&self) -> usize {
        self.answers.iter().map(Vec::len).sum()
    }
}

impl Queries {
    pub(crate) fn start(
        &mut self,
        query: SystemQuery<'_>,
        idna: &impl Idna,
        provider: &SystemDns,
    ) -> io::Result<()> {
        self.insert(query.lookup, query.deadline, || {
            Flight::start(query.question, idna, provider)
        })
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, delivery: Delivery) -> Poll<()> {
        self.poll_with(cx, delivery, native::Request::poll)
    }
}

impl<R> Queries<R> {
    pub(crate) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_lookup: HashMap::new(),
            ready: ReadySlots::new(limit)?,
            schedule: Schedule::default(),
            lease: None,
        })
    }

    fn insert(
        &mut self,
        lookup: LookupId,
        deadline: MonoInstant,
        start: impl FnOnce() -> io::Result<Flight<R>>,
    ) -> io::Result<()> {
        let index = lookup.resource_id().index;
        let limit = self.rows.limit();
        if index as usize >= limit {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.by_lookup.contains_key(&index) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }

        let entry = self.rows.reserve_entry().map_err(admission_error)?;
        let slot = entry.slot();
        self.by_lookup
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.schedule
            .reserve(slot, limit)
            .map_err(admission_error)?;
        self.ready.reserve(slot.offset()).map_err(admission_error)?;
        let flight = start()?;
        let wake = self.ready.install(slot.offset()).map_err(admission_error)?;
        entry.insert(Row {
            lookup,
            flight,
            wake: Some(wake),
        });
        let replaced = self.by_lookup.insert(index, slot);
        debug_assert!(replaced.is_none(), "lookup index {index} is already owned");
        self.schedule.insert(slot, deadline);
        Ok(())
    }

    pub(crate) fn cancel(&mut self, lookup: LookupId) {
        if let Some(&slot) = self.by_lookup.get(&lookup.resource_id().index)
            && self.rows.get(slot).is_some_and(|row| row.lookup == lookup)
        {
            self.remove(slot);
        }
    }

    pub(crate) fn expire(&mut self, now: MonoInstant) {
        while let Some((deadline, slot)) = self.schedule.next_deadline()
            && deadline <= now
        {
            self.remove(slot);
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<MonoInstant> {
        self.schedule.next_deadline().map(|(deadline, _)| deadline)
    }

    pub(crate) fn completed(&self) -> Option<Completed<'_>> {
        let row = self.rows.get(self.lease?)?;
        Some(Completed {
            lookup: row.lookup,
            answers: &row.flight.answers,
            failed: row.flight.failed,
        })
    }

    pub(crate) fn release_completed(&mut self) {
        if let Some(slot) = self.lease {
            self.remove(slot);
        }
    }

    fn poll_with(
        &mut self,
        cx: &mut Context<'_>,
        delivery: Delivery,
        mut poll_request: impl FnMut(&mut R, &mut Context<'_>) -> Poll<Outcome>,
    ) -> Poll<()> {
        if delivery == Delivery::Available
            && let Some(slot) = self.lease.or_else(|| self.schedule.next_completed())
        {
            self.lease = Some(slot);
            return Poll::Ready(());
        }
        if self.rows.is_empty() {
            return Poll::Pending;
        }

        self.ready.begin(cx.waker());
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let Some(row) = self.rows.get_mut(slot) else {
                continue;
            };
            let Some(wake) = &row.wake else {
                continue;
            };
            if row
                .flight
                .poll(&mut Context::from_waker(wake), &mut poll_request)
                .is_pending()
            {
                continue;
            }

            self.ready.remove(slot.offset());
            row.wake = None;
            if delivery == Delivery::Available {
                self.lease = Some(slot);
                return Poll::Ready(());
            }
            self.schedule.enqueue(slot);
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn remove(&mut self, slot: PackedSlot) {
        let Some(row) = self.rows.get(slot) else {
            return;
        };
        let index = row.lookup.resource_id().index;
        if row.wake.is_some() {
            self.ready.remove(slot.offset());
        }
        if self.lease == Some(slot) {
            self.lease = None;
        }
        let removed = self.by_lookup.remove(&index);
        debug_assert_eq!(removed, Some(slot));
        drop(self.rows.remove_retaining_initial_capacity(slot));
        self.rows.reclaim_sparse_capacity();
        self.schedule.remove(slot, self.rows.extent());
        let len = self.by_lookup.len();
        let capacity = self.by_lookup.capacity();
        if capacity > 4 && len <= capacity / 4 {
            self.by_lookup.shrink_to(len.saturating_mul(2).max(4));
        }
    }

    pub(crate) fn stop(&mut self) {
        self.ready.clear();
        self.rows.clear();
        self.by_lookup = HashMap::new();
        self.schedule = Schedule::default();
        self.lease = None;
    }
}

fn admission_error(error: Error) -> io::Error {
    match error {
        Error::Capacity => io::ErrorKind::WouldBlock.into(),
        Error::Conflict => io::ErrorKind::AlreadyExists.into(),
        error => io::Error::other(error),
    }
}

#[cfg(test)]
mod tests;
