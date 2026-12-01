//! The next possible expiry and the slots with ongoing maintenance work.
use super::{AdmissionCredit, Instant, PackedSlot, Protocol, Row};
use gnunet_resources::PackedSlots;

mod work;
use work::Work;

pub(super) struct Schedule {
    hard: Instant,
    bound: Instant,
    work: Work,
}

impl Schedule {
    pub(super) fn new(hard: Instant) -> Self {
        Self {
            hard,
            bound: hard,
            work: Work::default(),
        }
    }

    pub(super) const fn bound(&self) -> Instant {
        self.bound
    }

    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Protocol> {
        self.work.reserve(slot, limit)
    }

    pub(super) fn observe(&mut self, slot: PackedSlot, row: &Row<'_>) {
        // An original deadline can only bring the alarm forward. If a debt
        // clears or a row's idle deadline moves, a now-obsolete alarm may
        // wake once; the expiry pass checks current bounds before retiring.
        self.bound = row.bound(self.bound);
        self.work.set(slot, row.needs_maintenance());
    }

    pub(super) fn edit<'table, 'id>(
        &'table mut self,
        packed: &'table mut PackedSlots<Row<'id>>,
        slot: PackedSlot,
    ) -> Option<Mutation<'table, 'id>> {
        Some(Mutation {
            row: packed.get_mut(slot)?,
            schedule: self,
            slot,
        })
    }

    pub(super) fn refresh_bound(&mut self, packed: &PackedSlots<Row<'_>>) {
        self.bound = packed.values().fold(self.hard, |next, row| row.bound(next));
    }

    pub(super) fn work_from(&self, offset: usize) -> Option<PackedSlot> {
        self.work.next_from(offset)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot, empty: bool) {
        self.work.set(slot, false);
        if empty {
            self.bound = self.hard;
        }
    }

    pub(super) fn reclaim(&mut self, extent: usize) {
        self.work.reclaim(extent);
    }

    pub(super) fn clear(&mut self) {
        *self = Self::new(self.hard);
    }
}

pub(in crate::runtime) struct Mutation<'table, 'id> {
    pub(in crate::runtime) row: &'table mut Row<'id>,
    schedule: &'table mut Schedule,
    slot: PackedSlot,
}

impl Drop for Mutation<'_, '_> {
    fn drop(&mut self) {
        self.schedule.observe(self.slot, self.row);
    }
}

impl Row<'_> {
    pub(in crate::runtime) fn open_bound(&self) -> Instant {
        let hard = self.hard.min(self.idle);
        self.input.map_or(hard, |input| hard.min(input))
    }

    pub(in crate::runtime) fn needs_maintenance(&self) -> bool {
        self.is_closing()
            || self.send.is_some()
            || self.admission == AdmissionCredit::Withheld && self.queue_written
    }

    fn bound(&self, mut hard: Instant) -> Instant {
        if !self.is_closing() {
            hard = hard.min(self.open_bound());
        }
        if let Some(at) = self.retire_deadline() {
            hard = hard.min(at);
        }
        if let Some(send) = &self.send {
            hard = hard.min(send.hard);
        }
        if let Some(incoming) = &self.incoming {
            hard = hard.min(incoming.hard);
        }
        hard
    }
}
