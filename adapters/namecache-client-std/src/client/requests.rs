//! Owns admitted requests and the indexes over their current state.

mod body;
mod index;
mod order;
mod row;

use crate::{Completion, Error, LocalReason, Operation, scope::Scope};
pub(super) use body::{Draft, Purpose};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error as Fault;
use index::Index;
use order::{Order, Ready};
pub(super) use row::Bounds;
use row::Request;
use tokio::time::Instant;

pub(super) struct Requests<'id> {
    rows: PackedSlots<Request<'id>>,
    // The sole row can answer every selection directly. Keep the indexes only
    // once operations have overlapped, so later bursts reuse their storage.
    index: Option<Index>,
    bytes: usize,
}

impl<'id> Requests<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            index: None,
            bytes: 0,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) const fn bytes(&self) -> usize {
        self.bytes
    }

    #[cold]
    fn index_existing(&mut self) -> Result<(), Fault> {
        debug_assert_eq!(self.rows.len(), 1);
        let (slot, row) = self.rows.at(0).ok_or(Fault::Conflict)?;
        let mut index = Index::default();
        index
            .reserve(row.rid(), slot, self.rows.limit())?
            .commit(&self.rows, slot, row.schedule());
        self.index = Some(index);
        Ok(())
    }

    pub(super) fn insert(
        &mut self,
        scope: Scope<'id>,
        draft: Draft<'_>,
        id: u32,
        len: usize,
        bounds: Bounds,
        source_bytes: usize,
    ) -> Result<Operation<'id>, Error> {
        if self.index.is_none() && !self.rows.is_empty() {
            self.index_existing()?;
        }
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        let index = self
            .index
            .as_mut()
            .map(|index| index.reserve(id, slot, limit))
            .transpose()?;
        let operation = scope.operation(slot)?;
        let row = Request::new(operation, draft, id, len, bounds)?;
        let bytes = self
            .bytes
            .checked_add(row.retained_bytes())
            .ok_or(Fault::Overflow)?;
        if bytes > source_bytes {
            return Err(Fault::Capacity.into());
        }
        if let Some(index) = index {
            let schedule = row.schedule();
            entry.insert(row);
            index.commit(&self.rows, slot, schedule);
        } else {
            entry.insert(row);
        }
        self.bytes = bytes;
        Ok(operation)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Result<&Request<'id>, Fault> {
        self.rows.get(slot).ok_or(Fault::StaleGeneration)
    }

    pub(super) fn locate(&self, operation: Operation<'id>) -> Result<PackedSlot, Fault> {
        (self.get(operation.slot)?.operation() == operation)
            .then_some(operation.slot)
            .ok_or(Fault::StaleGeneration)
    }

    pub(super) fn response_target(&self, rid: u32) -> Option<PackedSlot> {
        let (slot, request) = match &self.index {
            Some(index) => {
                let slot = index.find(rid)?;
                (slot, self.rows.get(slot)?)
            }
            None => self.rows.at(0)?,
        };
        (request.rid() == rid && !request.is_finished()).then_some(slot)
    }

    fn select<K>(
        &self,
        indexed: impl FnOnce(&Order, &PackedSlots<Request<'id>>) -> Option<(K, PackedSlot)>,
        direct: impl FnOnce(&Request<'id>) -> Option<K>,
    ) -> Option<(K, PackedSlot)> {
        if let Some(index) = &self.index {
            indexed(&index.order, &self.rows)
        } else {
            let (slot, row) = self.rows.at(0)?;
            Some((direct(row)?, slot))
        }
    }

    fn next_ready(&self) -> Option<(Ready, PackedSlot)> {
        self.select(Order::next_ready, |row| row.schedule().ready())
    }

    pub(super) fn next_submit(&self) -> Option<PackedSlot> {
        let (key, slot) = self.next_ready()?;
        (key == Ready::Submit).then_some(slot)
    }

    pub(super) fn next_logical(&self) -> Option<(u64, PackedSlot)> {
        self.select(Order::next_logical, Request::logical)
    }

    pub(super) fn next_hard(&self) -> Option<(Instant, PackedSlot)> {
        self.select(Order::next_hard, Request::hard)
    }

    pub(super) fn next_drain(&self) -> Option<Instant> {
        if let Some(index) = &self.index {
            index.order.drain_deadline(&self.rows)
        } else {
            self.rows.at(0)?.1.drain()
        }
    }

    pub(super) fn next_expired(&self, now: Option<u64>, native: Instant) -> Option<PackedSlot> {
        self.next_hard()
            .filter(|&(at, _)| at <= native)
            .map(|(_, slot)| slot)
            .or_else(|| {
                let now = now?;
                self.next_logical()
                    .filter(|&(at, _)| at <= now)
                    .map(|(_, slot)| slot)
            })
    }

    pub(super) fn change<T>(
        &mut self,
        slot: PackedSlot,
        change: impl FnOnce(&mut Request<'id>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let row = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let before = self.index.as_ref().map(|_| row.schedule());
        let retained = row.retained_bytes();
        let result = change(row);
        // Only admission adds outbound bytes; transitions move or release them.
        self.bytes -= retained - row.retained_bytes();
        if let (Some(index), Some(before)) = (&mut self.index, before) {
            let after = row.schedule();
            index.order.update(&self.rows, slot, before, after);
        }
        result
    }

    pub(super) fn complete(&mut self) -> Option<Completion<'id>> {
        let (key, slot) = self.next_ready()?;
        if key != Ready::Complete {
            return None;
        }
        let row = self.rows.remove_retaining_initial_capacity(slot)?;
        if let Some(index) = &mut self.index {
            index.remove(&self.rows, slot, &row);
            self.rows.reclaim_sparse_capacity();
        }
        row.into_completion()
    }

    pub(super) fn invalidate(&mut self, reason: LocalReason) -> (usize, usize) {
        let (mut operations, mut exposed) = (0, 0);
        for position in 0..self.rows.len() {
            let Some((slot, row)) = self.rows.at_mut(position) else {
                continue;
            };
            if row.is_finished() {
                continue;
            }
            operations += 1;
            if row.exposed() {
                exposed += 1;
            }
            let before = self.index.as_ref().map(|_| row.schedule());
            row.finish_loss(reason);
            if let (Some(index), Some(before)) = (&mut self.index, before) {
                let after = row.schedule();
                index.order.update(&self.rows, slot, before, after);
            }
        }
        self.bytes = 0;
        (operations, exposed)
    }
}
