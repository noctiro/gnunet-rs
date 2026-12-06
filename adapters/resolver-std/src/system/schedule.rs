use gnunet_resources::{PackedSlot, reclaim_sparse, try_reserve_bounded};
use gnunet_types::{
    Error, MonoInstant,
    slot_heap::{Cell, Heap},
};

#[derive(Clone, Copy)]
enum State {
    Tracked(MonoInstant),
    Queued(MonoInstant),
}

impl State {
    fn deadline(self) -> MonoInstant {
        match self {
            Self::Tracked(at) | Self::Queued(at) => at,
        }
    }
}

#[derive(Default)]
struct Entry {
    state: Option<State>,
    deadline_rank: Cell,
    completed_rank: Cell,
}

impl Entry {
    fn deadline(&self) -> Option<MonoInstant> {
        self.state.map(State::deadline)
    }

    fn completed(&self) -> Option<MonoInstant> {
        match self.state {
            Some(State::Queued(at)) => Some(at),
            _ => None,
        }
    }
}

/// Each live row has one expiry key, including results awaiting IPC credit.
/// Results waiting for credit also enter a separate index for delivery.
#[derive(Default)]
pub(super) struct Schedule {
    entries: Vec<Entry>,
    deadlines: Heap,
    completed: Heap,
}

impl Schedule {
    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        let additional = slot.after().saturating_sub(self.entries.len());
        try_reserve_bounded(&mut self.entries, limit, additional)
    }

    pub(super) fn insert(&mut self, slot: PackedSlot, deadline: MonoInstant) {
        if slot.after() > self.entries.len() {
            self.entries.resize_with(slot.after(), Entry::default);
        }
        self.entries[slot.offset()].state = Some(State::Tracked(deadline));
        self.update_deadline(slot);
    }

    pub(super) fn enqueue(&mut self, slot: PackedSlot) {
        let entry = &mut self.entries[slot.offset()];
        entry.state = entry.deadline().map(State::Queued);
        self.update_completed(slot);
    }

    pub(super) fn remove(&mut self, slot: PackedSlot, extent: usize) {
        self.entries[slot.offset()].state = None;
        self.update_deadline(slot);
        self.update_completed(slot);
        self.entries.truncate(extent);
        reclaim_sparse(&mut self.entries);
    }

    pub(super) fn next_deadline(&self) -> Option<(MonoInstant, PackedSlot)> {
        let offset = self
            .deadlines
            .first(&self.entries, |entry| &entry.deadline_rank)?;
        Some((
            self.entries[offset].deadline()?,
            PackedSlot::from_offset(offset)?,
        ))
    }

    pub(super) fn next_completed(&self) -> Option<PackedSlot> {
        PackedSlot::from_offset(
            self.completed
                .first(&self.entries, |entry| &entry.completed_rank)?,
        )
    }

    fn update_deadline(&mut self, slot: PackedSlot) {
        self.deadlines.update(
            &mut self.entries,
            slot.offset(),
            |entry| &mut entry.deadline_rank,
            |entry, _| entry.deadline(),
        );
    }

    fn update_completed(&mut self, slot: PackedSlot) {
        self.completed.update(
            &mut self.entries,
            slot.offset(),
            |entry| &mut entry.completed_rank,
            |entry, _| entry.completed(),
        );
    }
}
