//! Peer records own their identity directory and original deadlines.

mod state;

use super::storage::{MIN_GROWTH, growth, install, minimum};
use super::{Completion, EffectId, Peer, add, bytes, reserve};
use alloc::vec::Vec;
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};

pub(super) use state::{PeerState, Seed};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Slot(u32);

impl Slot {
    fn at(index: usize) -> Self {
        debug_assert!(u32::try_from(index).is_ok());
        Self(index as u32)
    }

    const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Live(Occupied),
    Vacant { next: Option<Slot> },
}

#[derive(Clone, Copy)]
struct Occupied {
    peer: Peer,
    order: u64,
    state: PeerState,
}

#[derive(Clone, Copy)]
struct Row {
    entry: Entry,
    // This cell can hold a different peer's heap rank even while vacant.
    timer: Cell,
}

impl Row {
    fn deadline(&self) -> Option<u64> {
        match self.entry {
            Entry::Live(row) => row.state.deadline(),
            Entry::Vacant { .. } => None,
        }
    }
}

#[derive(Default)]
pub(super) struct PeerTable {
    rows: Vec<Row>,
    // Sorted by the full public identity; keys live only in their original rows.
    directory: Vec<Slot>,
    deadlines: Heap,
    free: Option<Slot>,
    last_order: u64,
}

pub(super) struct PeerGrowth {
    rows: Vec<Row>,
    directory: Vec<Slot>,
}

pub(super) struct GrowthRequest {
    rows: usize,
    directory: usize,
    final_len: usize,
}

impl GrowthRequest {
    pub(super) fn minimum_bytes(&self, table: &PeerTable) -> Result<usize, Error> {
        add(
            minimum(&table.rows, self.rows)?,
            minimum(&table.directory, self.directory)?,
        )
    }

    pub(super) fn reserve(
        self,
        table: &PeerTable,
        limit: usize,
        spare: &mut usize,
    ) -> Result<PeerGrowth, Error> {
        if self.final_len > limit {
            return Err(Error::Capacity);
        }
        Ok(PeerGrowth {
            rows: growth(&table.rows, self.rows, limit, spare)?,
            directory: growth(&table.directory, self.directory, limit, spare)?,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) struct Edit {
    pub(super) peer: Peer,
    pub(super) slot: Option<Slot>,
    pub(super) row: PeerState,
}

impl Edit {
    pub(super) fn publish(self, peers: &mut PeerTable) {
        if let Some(slot) = self.slot {
            peers.update(slot, self.row);
        } else {
            peers.insert(self.peer, self.row);
        }
    }
}

impl PeerGrowth {
    pub(super) fn bytes(&self) -> Result<usize, Error> {
        add(bytes(&self.rows)?, bytes(&self.directory)?)
    }

    pub(super) fn install(self, live: &mut PeerTable) {
        install(self.rows, &mut live.rows);
        install(self.directory, &mut live.directory);
    }
}

impl PeerTable {
    pub(super) fn len(&self) -> usize {
        self.directory.len()
    }

    fn search(&self, peer: &Peer) -> Result<usize, usize> {
        self.directory
            .binary_search_by(|&slot| self.occupied(slot).peer.cmp(peer))
    }

    pub(super) fn find(&self, peer: &Peer) -> Option<Slot> {
        self.search(peer).ok().map(|index| self.directory[index])
    }

    pub(super) fn get(&self, peer: &Peer) -> Option<&PeerState> {
        self.find(peer).map(|slot| self.state(slot))
    }

    pub(super) fn edit(&self, peer: Peer) -> Edit {
        let slot = self.find(&peer);
        let row = slot.map_or_else(PeerState::new, |slot| *self.state(slot));
        Edit { peer, slot, row }
    }

    pub(super) fn state(&self, slot: Slot) -> &PeerState {
        &self.occupied(slot).state
    }

    pub(super) fn peer(&self, slot: Slot) -> Peer {
        self.occupied(slot).peer
    }

    #[expect(
        clippy::unreachable,
        reason = "only occupied slots are issued to callers"
    )]
    fn occupied(&self, slot: Slot) -> &Occupied {
        let Entry::Live(row) = &self.rows[slot.index()].entry else {
            unreachable!("peer directory and staged edits address live slots")
        };
        row
    }

    #[expect(
        clippy::unreachable,
        reason = "only occupied slots are issued to callers"
    )]
    pub(super) fn update(&mut self, slot: Slot, state: PeerState) {
        let Entry::Live(row) = &mut self.rows[slot.index()].entry else {
            unreachable!("updates address a live peer slot")
        };
        let changed = row.state.deadline() != state.deadline();
        row.state = state;
        if changed {
            self.refresh_deadline(slot);
        }
    }

    #[expect(
        clippy::expect_used,
        clippy::unreachable,
        reason = "preflight stages unique identities and only retirement writes the free list"
    )]
    fn insert(&mut self, peer: Peer, state: PeerState) {
        let rank = self
            .search(&peer)
            .expect_err("new peer is absent from the directory");
        self.last_order += 1; // Checked during reservation.
        let entry = Entry::Live(Occupied {
            peer,
            order: self.last_order,
            state,
        });
        let slot = if let Some(slot) = self.free {
            let row = &mut self.rows[slot.index()];
            let Entry::Vacant { next } = row.entry else {
                unreachable!("free list addresses only vacant slots")
            };
            self.free = next;
            row.entry = entry;
            slot
        } else {
            let slot = Slot::at(self.rows.len());
            debug_assert!(self.rows.len() < self.rows.capacity());
            self.rows.push(Row {
                entry,
                timer: Cell::EMPTY,
            });
            slot
        };
        debug_assert!(self.len() < self.directory.capacity());
        self.directory.insert(rank, slot);
        if state.deadline().is_some() {
            self.refresh_deadline(slot);
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "insertion always indexes the occupied slot"
    )]
    pub(super) fn remove(&mut self, slot: Slot) {
        let rank = self
            .search(&self.occupied(slot).peer)
            .expect("a live peer has a directory entry");
        self.directory.remove(rank);
        self.rows[slot.index()].entry = Entry::Vacant { next: self.free };
        self.refresh_deadline(slot);
        self.free = Some(slot);
        if self.directory.is_empty() {
            self.last_order = 0;
        }
    }

    pub(super) fn release_idle_storage(&mut self) {
        if self.directory.is_empty()
            && (self.rows.capacity() > MIN_GROWTH || self.directory.capacity() > MIN_GROWTH)
        {
            self.rows = Vec::new();
            self.directory = Vec::new();
            self.free = None;
        }
    }

    pub(super) fn finish_pull(&mut self, peer: &Peer, id: EffectId<'_>, completion: Completion) {
        if let Some(slot) = self.find(peer) {
            let mut state = *self.state(slot);
            state.finish_pull(id, completion);
            self.update(slot, state);
        }
    }

    fn refresh_deadline(&mut self, slot: Slot) {
        self.deadlines.update(
            &mut self.rows,
            slot.index(),
            |row| &mut row.timer,
            |row, _| row.deadline(),
        );
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        self.deadlines
            .first(&self.rows, |row| &row.timer)
            .and_then(|slot| self.rows[slot].deadline())
    }

    pub(super) fn is_due(&self, peer: &Peer, now: u64) -> bool {
        self.find(peer)
            .and_then(|slot| self.rows[slot.index()].deadline())
            .is_some_and(|until| until <= now)
    }

    fn visit_due(&self, now: u64, mut visit: impl FnMut(Slot) -> bool) {
        self.deadlines.visit(
            &self.rows,
            |row| &row.timer,
            |index| {
                if self.rows[index]
                    .deadline()
                    .is_some_and(|until| until <= now)
                {
                    visit(Slot::at(index))
                } else {
                    false
                }
            },
        );
    }

    pub(super) fn due(
        &self,
        now: u64,
        max_effects: usize,
        max_bytes: usize,
    ) -> Result<Vec<Slot>, Error> {
        let mut count = 0;
        let limit = max_effects.min(max_bytes / core::mem::size_of::<Slot>());
        self.visit_due(now, |_| {
            count += 1;
            count <= limit
        });
        if count > limit {
            return Err(Error::Capacity);
        }
        let mut due = Vec::new();
        reserve(&mut due, count)?;
        if bytes(&due)? > max_bytes {
            return Err(Error::Capacity);
        }
        self.visit_due(now, |slot| {
            due.push(slot);
            true
        });
        due.sort_unstable_by_key(|&slot| self.occupied(slot).order);
        Ok(due)
    }

    pub(super) fn bytes(&self) -> Result<usize, Error> {
        add(bytes(&self.rows)?, bytes(&self.directory)?)
    }

    pub(super) fn growth_for(
        &self,
        additional: usize,
        retiring: usize,
    ) -> Result<GrowthRequest, Error> {
        let remaining = self
            .len()
            .checked_sub(retiring)
            .ok_or(Error::InvalidInput)?;
        let order = if remaining == 0 { 0 } else { self.last_order };
        order
            .checked_add(u64::try_from(additional).map_err(|_| Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        let final_len = add(remaining, additional)?;
        Ok(GrowthRequest {
            rows: final_len.saturating_sub(self.rows.len()),
            directory: final_len.saturating_sub(self.len()),
            final_len,
        })
    }
}
