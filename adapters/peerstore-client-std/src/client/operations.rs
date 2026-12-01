//! The original operation rows and indexes used by a multiplexed MQ.
mod state;

use crate::{Error, Operation};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlotSet, PackedSlots};
use gnunet_types::Error as Fault;
pub(super) use state::{State, Work};
use std::collections::HashMap;

struct Indexes {
    rids: HashMap<u32, PackedSlot>,
    work: PackedSlotSet,
    deadlines: PackedSlotHeap,
}

impl Indexes {
    fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rids: HashMap::new(),
            work: PackedSlotSet::new(limit)?,
            deadlines: PackedSlotHeap::default(),
        })
    }

    fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Fault> {
        self.rids.try_reserve(1).map_err(|_| Fault::Capacity)?;
        self.work.reserve(slot)?;
        self.deadlines.reserve(slot, limit)
    }

    fn attach(&mut self, rows: &PackedSlots<State<'_>>, slot: PackedSlot, row: &State<'_>) {
        let previous = self.rids.insert(row.operation.rid(), slot);
        debug_assert!(previous.is_none());
        if row.work().is_some() {
            self.work.insert_reserved(slot);
        }
        self.deadlines.attach(slot);
        self.deadlines.update(rows, slot, expiry);
    }

    fn remove(&mut self, rows: &PackedSlots<State<'_>>, slot: PackedSlot, row: &State<'_>) {
        let previous = self.rids.remove(&row.operation.rid());
        debug_assert_eq!(previous, Some(slot));
        self.work.remove(slot);
        self.work.reclaim(rows.extent());
        self.deadlines.remove(rows, slot, expiry);
        let capacity = self.rids.capacity();
        if capacity > 7 && rows.len() <= capacity / 4 {
            let mut compact = HashMap::new();
            if compact.try_reserve((rows.len() * 2).max(4)).is_ok() {
                compact.extend(self.rids.drain());
                self.rids = compact;
            }
        }
    }
}

fn expiry(state: &State<'_>) -> Option<u64> {
    Some(state.deadline())
}

#[derive(Clone, Copy)]
pub(super) enum Retention {
    Reuse,
    Release,
}

pub(super) struct Operations<'id> {
    rows: PackedSlots<State<'id>>,
    // An idle client and a dedicated monitor never allocate indexes.
    indexes: Option<Box<Indexes>>,
}

impl<'id> Operations<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            indexes: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn limit(&self) -> usize {
        self.rows.limit()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&State<'id>> {
        self.rows.get(slot)
    }

    pub(super) fn first_slot_from(&self, offset: usize) -> Option<PackedSlot> {
        self.rows.first_slot_from(offset)
    }

    pub(super) fn only(&self) -> Option<(PackedSlot, &State<'id>)> {
        debug_assert!(self.len() <= 1);
        self.rows.at(0)
    }

    pub(super) fn for_rid(&self, rid: u32) -> Option<(PackedSlot, &State<'id>)> {
        let (slot, row) = if let Some(indexes) = &self.indexes {
            let slot = *indexes.rids.get(&rid)?;
            (slot, self.rows.get(slot)?)
        } else {
            self.only()?
        };
        (row.operation.rid() == rid).then_some((slot, row))
    }

    pub(super) fn next_work(&self, offset: usize) -> Option<(PackedSlot, Work)> {
        let (slot, row) = if let Some(indexes) = &self.indexes {
            let slot = indexes.work.first_from(offset)?;
            (slot, self.rows.get(slot)?)
        } else {
            let (slot, row) = self.only()?;
            if slot.offset() < offset {
                return None;
            }
            (slot, row)
        };
        Some((slot, row.work()?))
    }

    pub(super) fn next_deadline(&self) -> Option<(u64, PackedSlot)> {
        if let Some(indexes) = &self.indexes {
            indexes.deadlines.first(&self.rows, expiry)
        } else {
            self.only().map(|(slot, row)| (row.deadline(), slot))
        }
    }

    pub(super) fn insert(
        &mut self,
        build: impl FnOnce(PackedSlot) -> Result<State<'id>, Error>,
    ) -> Result<Operation<'id>, Error> {
        let slot = self.rows.reserve_slot()?;
        let limit = self.limit();
        let mut new_indexes = None;
        if let Some(indexes) = &mut self.indexes {
            indexes.reserve(slot, limit)?;
        } else if let Some((old, row)) = self.only() {
            let mut indexes = Indexes::new(limit)?;
            indexes.reserve(old, limit)?;
            indexes.attach(&self.rows, old, row);
            indexes.reserve(slot, limit)?;
            new_indexes = Some(indexes);
        }
        let slot = self.rows.insert_reserved_with(build)?;
        let row = self.rows.get(slot).ok_or(Fault::Stale)?;
        if let Some(indexes) = new_indexes {
            self.indexes = Some(Box::new(indexes));
        }
        if let Some(indexes) = &mut self.indexes {
            indexes.attach(&self.rows, slot, row);
        }
        Ok(row.operation)
    }

    pub(super) fn change<T>(
        &mut self,
        slot: PackedSlot,
        change: impl FnOnce(&mut State<'id>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let row = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        let before = self
            .indexes
            .as_ref()
            .map(|_| (row.work().is_some(), row.deadline()));
        let result = change(row);
        if let (Some(indexes), Some((was_ready, deadline))) = (&mut self.indexes, before) {
            let ready = row.work().is_some();
            let deadline_changed = row.deadline() != deadline;
            if ready != was_ready {
                if ready {
                    indexes.work.insert_reserved(slot);
                } else {
                    indexes.work.remove(slot);
                }
            }
            if deadline_changed {
                indexes.deadlines.update(&self.rows, slot, expiry);
            }
        }
        result
    }

    pub(super) fn remove(&mut self, slot: PackedSlot, retention: Retention) -> Option<State<'id>> {
        let row = match retention {
            Retention::Reuse => self.rows.remove_retaining_initial_capacity(slot),
            Retention::Release => self.rows.remove(slot),
        }?;
        if self.rows.is_empty() {
            self.indexes = None;
        } else if let Some(indexes) = &mut self.indexes {
            indexes.remove(&self.rows, slot, &row);
            self.rows.reclaim_sparse_capacity();
        }
        Some(row)
    }
}
