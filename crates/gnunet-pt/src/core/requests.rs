//! Original callback ownership, admission order and channel-local DNS IDs.

use super::{Attempt, Brand, Job, Request, RequestKey, Source, Tunnel, Work, payload};
use crate::Error;
use alloc::vec::Vec;
use core::ops::Range;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse_above, try_reserve_bounded};
use payload::{Decision, Query, Translation};

// Keep a small reusable metadata working set after bursts. This excludes packet
// payloads and is a byte budget so it scales with row width on each target.
const REUSE_BYTES: usize = 4 * 1024;
const REUSE_ROWS: usize =
    REUSE_BYTES / (size_of::<Row<'static>>() + size_of::<Binding>() + 4 * size_of::<PackedSlot>());

#[derive(Clone, Copy)]
pub(super) struct Send<'a> {
    pub(super) attempt: Attempt<'a>,
    pub(super) tunnel: Tunnel<'a>,
    pub(super) id: u16,
}

#[derive(Clone, Copy)]
pub(super) enum Pre<'a> {
    Ready,
    Prepared(Send<'a>),
    Queued(Send<'a>),
    Waiting(Send<'a>),
}

#[derive(Clone, Copy)]
pub(super) enum Post<'a> {
    Allocate,
    Pending(Job<'a>),
    Rewrite,
}

pub(super) enum State<'a> {
    Query(Query, Pre<'a>),
    Translate(Translation, Post<'a>),
    Ready(Decision),
    Queued,
}

pub(super) enum Pending {
    Reply(PackedSlot),
    Allocate(PackedSlot),
    Query(PackedSlot),
}

impl<'a> State<'a> {
    fn reservation(&self) -> Result<usize, Error> {
        match self {
            Self::Query(query, _) => Ok(query.capacity()),
            Self::Translate(translation, _) => translation.capacity(),
            Self::Ready(Decision::Answer(bytes)) => Ok(bytes.capacity()),
            _ => Ok(0),
        }
    }

    fn binding(&self) -> Option<Send<'a>> {
        match *self {
            Self::Query(_, Pre::Prepared(send) | Pre::Queued(send) | Pre::Waiting(send)) => {
                Some(send)
            }
            _ => None,
        }
    }
}

pub(super) struct Row<'a> {
    pub(super) request: Request<'a>,
    pub(super) source: Source<'a>,
    pub(super) until: u64,
    pub(super) state: State<'a>,
    id: [u8; 8],
    reserved: usize,
}

impl<'a> Row<'a> {
    fn ingress(&self) -> (u64, [u8; 8]) {
        (self.source.0.serial, self.id)
    }

    pub(super) fn reply(&self) -> Result<Work<'a, '_>, Error> {
        let State::Ready(decision) = &self.state else {
            return Err(Error::Conflict);
        };
        Ok(Work::Reply {
            request: self.request,
            source: self.source,
            id: self.id,
            decision: decision.wire(),
            expires: self.until,
        })
    }
}

#[derive(Clone, Copy)]
struct Binding {
    tunnel: u64,
    wire: u16,
    slot: PackedSlot,
}

impl Binding {
    const fn key(self) -> (u64, u16) {
        (self.tunnel, self.wire)
    }
}

pub(super) struct Requests<'a> {
    rows: PackedSlots<Row<'a>>,
    order: Vec<PackedSlot>,
    ingress: Vec<PackedSlot>,
    bindings: Vec<Binding>,
    reserved: usize,
    budget: usize,
    next_expiry: u64,
}

impl<'a> Requests<'a> {
    pub(super) fn new(limit: usize, budget: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            order: Vec::new(),
            ingress: Vec::new(),
            bindings: Vec::new(),
            reserved: 0,
            budget,
            next_expiry: u64::MAX,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) const fn remaining_bytes(&self) -> usize {
        self.budget - self.reserved
    }

    #[cfg(test)]
    pub(super) const fn reserved_bytes(&self) -> usize {
        self.reserved
    }

    fn input_index(&self, key: (u64, [u8; 8])) -> Result<usize, usize> {
        self.ingress
            .binary_search_by_key(&Some(key), |&slot| self.rows.get(slot).map(Row::ingress))
    }

    pub(super) fn vacant(&self, source: Source<'a>, id: [u8; 8]) -> Result<usize, Error> {
        if self.rows.is_full() {
            return Err(Error::Capacity);
        }
        self.input_index((source.0.serial, id))
            .err()
            .ok_or(Error::Replay)
    }

    pub(super) fn insert(
        &mut self,
        position: usize,
        source: Source<'a>,
        id: [u8; 8],
        until: u64,
        state: State<'a>,
        original: Brand<'a>,
    ) -> Result<Request<'a>, Error> {
        let reserved = state.reservation()?;
        if reserved > self.remaining_bytes() {
            return Err(Error::Capacity);
        }
        let limit = self.rows.limit();
        try_reserve_bounded(&mut self.order, limit, 1)?;
        try_reserve_bounded(&mut self.ingress, limit, 1)?;
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        let request = Request(RequestKey { slot, original });
        entry.insert(Row {
            request,
            source,
            until,
            state,
            id,
            reserved,
        });
        self.order.push(slot);
        self.ingress.insert(position, slot);
        self.reserved += reserved;
        self.next_expiry = self.next_expiry.min(until);
        Ok(request)
    }

    pub(super) fn slot(&self, request: Request<'a>) -> Result<PackedSlot, Error> {
        let slot = request.0.slot;
        self.rows
            .get(slot)
            .filter(|row| row.request == request)
            .ok_or(Error::Stale)?;
        Ok(slot)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Result<&Row<'a>, Error> {
        self.rows.get(slot).ok_or(Error::Stale)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Result<&mut Row<'a>, Error> {
        self.rows.get_mut(slot).ok_or(Error::Stale)
    }

    pub(super) fn original_mut(&mut self, request: Request<'a>) -> Result<&mut Row<'a>, Error> {
        self.rows
            .get_mut(request.0.slot)
            .filter(|row| row.request == request)
            .ok_or(Error::Stale)
    }

    pub(super) fn expire(
        &mut self,
        now: u64,
        mut timeout: impl FnMut(Tunnel<'a>),
    ) -> Result<(), Error> {
        // Do not visit every live row on turns between original deadlines.
        // Retirement can leave an earlier check scheduled, but never a later one.
        if now < self.next_expiry {
            return Ok(());
        }
        let mut next = u64::MAX;
        for index in 0..self.rows.len() {
            let (slot, row) = self.rows.at(index).ok_or(Error::Conflict)?;
            if now < row.until {
                next = next.min(row.until);
                continue;
            }
            if matches!(row.state, State::Queued | State::Ready(Decision::Drop)) {
                continue;
            }
            if let State::Query(_, Pre::Waiting(send)) = row.state {
                timeout(send.tunnel);
            }
            self.ready(slot, Decision::Drop)?;
        }
        self.next_expiry = next;
        Ok(())
    }

    pub(super) fn next(&self) -> Option<Pending> {
        let mut allocate = None;
        let mut query = None;
        for &slot in &self.order {
            match self.rows.get(slot).map(|row| &row.state) {
                Some(State::Ready(_) | State::Translate(_, Post::Rewrite)) => {
                    return Some(Pending::Reply(slot));
                }
                Some(State::Translate(_, Post::Allocate)) if allocate.is_none() => {
                    allocate = Some(Pending::Allocate(slot));
                }
                Some(State::Query(_, Pre::Ready)) if query.is_none() => {
                    query = Some(Pending::Query(slot));
                }
                _ => {}
            }
        }
        allocate.or(query)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Row<'a>> {
        self.rows.values()
    }

    fn binding_index(&self, send: Send<'a>) -> Result<usize, usize> {
        self.bindings
            .binary_search_by_key(&(send.tunnel.0.serial, send.id), |binding| binding.key())
    }

    fn remove_binding(&mut self, send: Send<'a>) -> Result<(), Error> {
        let pos = self.binding_index(send).map_err(|_| Error::Conflict)?;
        self.bindings.remove(pos);
        reclaim_sparse_above(&mut self.bindings, REUSE_ROWS);
        Ok(())
    }

    pub(super) fn ready(&mut self, slot: PackedSlot, decision: Decision) -> Result<(), Error> {
        if let Some(send) = self.get(slot)?.state.binding() {
            self.remove_binding(send)?;
        }
        self.get_mut(slot)?.state = State::Ready(decision);
        Ok(())
    }

    pub(super) fn prepare(&mut self, slot: PackedSlot, send: Send<'a>) -> Result<(), Error> {
        let index = self.binding_index(send).err().ok_or(Error::Conflict)?;
        try_reserve_bounded(&mut self.bindings, self.rows.limit(), 1)?;
        let State::Query(query, phase @ Pre::Ready) = &mut self.get_mut(slot)?.state else {
            return Err(Error::Conflict);
        };
        query.set_wire_id(send.id);
        *phase = Pre::Prepared(send);
        self.bindings.insert(
            index,
            Binding {
                tunnel: send.tunnel.0.serial,
                wire: send.id,
                slot,
            },
        );
        Ok(())
    }

    fn tunnel_range(&self, tunnel: Tunnel<'a>) -> Range<usize> {
        let start = self
            .bindings
            .partition_point(|binding| binding.tunnel < tunnel.0.serial);
        let end = self
            .bindings
            .partition_point(|binding| binding.tunnel <= tunnel.0.serial);
        start..end
    }

    fn last_binding(&self, tunnel: Tunnel<'a>) -> Option<&Binding> {
        let end = self
            .bindings
            .partition_point(|binding| binding.tunnel <= tunnel.0.serial);
        self.bindings[..end]
            .last()
            .filter(|binding| binding.tunnel == tunnel.0.serial)
    }

    pub(super) fn has_binding(&self, tunnel: Tunnel<'a>) -> bool {
        self.last_binding(tunnel).is_some()
    }

    pub(super) fn prepared(&self, tunnel: Tunnel<'a>) -> Option<&Row<'a>> {
        // One prepared query blocks admission of a later wire ID on this tunnel.
        let binding = self.last_binding(tunnel)?;
        self.rows.get(binding.slot).filter(|row| {
            matches!(row.state, State::Query(_, Pre::Prepared(send)) if send.tunnel == tunnel)
        })
    }

    pub(super) fn response(
        &mut self,
        tunnel: Tunnel<'a>,
        id: u16,
        now: u64,
        receive: impl FnOnce(&mut Query) -> Result<Decision, Error>,
    ) -> Result<bool, Error> {
        let Ok(index) = self
            .bindings
            .binary_search_by_key(&(tunnel.0.serial, id), |binding| binding.key())
        else {
            return Ok(false);
        };
        let slot = self.bindings[index].slot;
        let row = self.get_mut(slot)?;
        if now >= row.until {
            return Ok(false);
        }
        let State::Query(query, Pre::Waiting(send)) = &mut row.state else {
            return Ok(false);
        };
        if send.tunnel != tunnel || send.id != id {
            return Ok(false);
        }
        row.state = State::Ready(receive(query)?);
        self.bindings.remove(index);
        reclaim_sparse_above(&mut self.bindings, REUSE_ROWS);
        Ok(true)
    }

    pub(super) fn retry(&mut self, tunnel: Tunnel<'a>, attempts: u32) -> Result<(), Error> {
        let range = self.tunnel_range(tunnel);
        for binding in self.bindings.drain(range) {
            let row = self.rows.get_mut(binding.slot).ok_or(Error::Conflict)?;
            let State::Query(query, phase) = &mut row.state else {
                return Err(Error::Conflict);
            };
            if query.attempts >= attempts {
                row.state = State::Ready(Decision::Drop);
            } else {
                *phase = Pre::Ready;
            }
        }
        reclaim_sparse_above(&mut self.bindings, REUSE_ROWS);
        Ok(())
    }

    pub(super) fn retire_written(
        &mut self,
        source: Source<'a>,
        request: Request<'a>,
    ) -> Result<(), Error> {
        let slot = request.0.slot;
        let row = self.get(slot)?;
        if row.request != request || row.source != source || !matches!(row.state, State::Queued) {
            return Err(Error::Stale);
        }
        let key = row.ingress();
        let serial = row.request.0.original.serial;
        let input = self.input_index(key).map_err(|_| Error::Conflict)?;
        let rank = if self.order.first() == Some(&slot) {
            0
        } else {
            self.order
                .binary_search_by_key(&Some(serial), |&slot| {
                    self.rows.get(slot).map(|row| row.request.0.original.serial)
                })
                .map_err(|_| Error::Conflict)?
        };
        self.order.remove(rank);
        self.ingress.remove(input);
        let row = self
            .rows
            .remove_retaining_capacity(slot, REUSE_ROWS)
            .ok_or(Error::Conflict)?;
        self.reserved -= row.reserved;
        self.reclaim();
        Ok(())
    }

    pub(super) fn retire_source(&mut self, source: Source<'a>) -> Result<(), Error> {
        let mut index = 0;
        while let Some((slot, row)) = self.rows.at(index) {
            if row.source == source {
                let row = self
                    .rows
                    .remove_retaining_capacity(slot, REUSE_ROWS)
                    .ok_or(Error::Conflict)?;
                self.reserved -= row.reserved;
            } else {
                index += 1;
            }
        }
        self.order.retain(|&slot| self.rows.get(slot).is_some());
        self.ingress.retain(|&slot| self.rows.get(slot).is_some());
        self.bindings
            .retain(|binding| self.rows.get(binding.slot).is_some());
        reclaim_sparse_above(&mut self.bindings, REUSE_ROWS);
        self.reclaim();
        Ok(())
    }

    fn reclaim(&mut self) {
        if self.rows.is_empty() {
            self.next_expiry = u64::MAX;
        }
        self.rows.reclaim_sparse_capacity_above(REUSE_ROWS);
        reclaim_sparse_above(&mut self.order, REUSE_ROWS);
        reclaim_sparse_above(&mut self.ingress, REUSE_ROWS);
    }
}
