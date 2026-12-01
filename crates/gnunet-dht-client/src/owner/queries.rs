//! Original GET rows, correlation, and the fair queue of pending wire work.

use super::{
    Action, Cancel, bytes, reserved,
    storage::{KnownResults, RESULT_HASH_BYTES, ResultHistory, SourceBudget},
};
use crate::{GetId, identity::Brand, ipc};
use alloc::vec::Vec;
use gnunet_resources::{PackedSlot, PackedSlots, try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;
use gnunet_wire::official::OwnedFrame;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Kind {
    Start,
    Known,
    Stop,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    New,
    StartIssued,
    Live,
    StopReady,
    StopIssued,
}

impl Phase {
    const fn stopping(self) -> bool {
        matches!(self, Self::StopReady | Self::StopIssued)
    }
}

struct GetSource {
    wire: ipc::RequestId,
    key: [u8; 64],
    block_type: u32,
    options: u32,
    replication: u32,
    extended: Zeroizing<Vec<u8>>,
}

impl GetSource {
    fn new(
        message: ipc::Get<'_>,
        frame_bytes: usize,
        sources: &SourceBudget,
    ) -> Result<Self, Error> {
        let len = message.encoded_len()?;
        if len > frame_bytes {
            return Err(Error::TooLarge);
        }
        sources.check(len)?;
        let mut extended = Zeroizing::new(reserved(message.extended_query.len())?);
        sources.check(ipc::GET_FIXED_LEN + extended.capacity())?;
        extended.extend_from_slice(message.extended_query);
        Ok(Self {
            wire: message.id,
            key: *message.key,
            block_type: message.block_type,
            options: message.options,
            replication: message.replication,
            extended,
        })
    }

    fn wire_len(&self) -> usize {
        ipc::GET_FIXED_LEN + self.extended.len()
    }

    fn charge(&self) -> usize {
        ipc::GET_FIXED_LEN + self.extended.capacity()
    }

    fn request(&self) -> ipc::Get<'_> {
        ipc::Get {
            options: self.options,
            replication: self.replication,
            block_type: self.block_type,
            key: &self.key,
            id: self.wire,
            extended_query: &self.extended,
        }
    }

    fn matches(&self, result: &ipc::ResultMessage<'_>) -> bool {
        self.key == *result.key && (self.block_type == 0 || self.block_type == result.block_type)
    }
}

struct Query {
    serial: u64,
    source: GetSource,
    known: KnownResults,
    phase: Phase,
    ready: Links,
}

impl Query {
    fn work(&self) -> Option<Kind> {
        match self.phase {
            Phase::New => Some(Kind::Start),
            Phase::StartIssued | Phase::Live => {
                (!self.known.pending().is_empty()).then_some(Kind::Known)
            }
            Phase::StopReady => Some(Kind::Stop),
            Phase::StopIssued => None,
        }
    }

    fn known_chunk(&self, frame_bytes: usize) -> &[[u8; RESULT_HASH_BYTES]] {
        let max = (frame_bytes - ipc::CONTROL_FIXED_LEN) / RESULT_HASH_BYTES;
        let pending = self.known.pending();
        &pending[..pending.len().min(max)]
    }

    fn source_charge(&self) -> usize {
        self.source.charge() + self.known.retained_bytes()
    }
}

#[derive(Default)]
struct Links {
    prev: Option<PackedSlot>,
    next: Option<PackedSlot>,
}

#[derive(Default)]
struct Ready {
    first: Option<PackedSlot>,
    last: Option<PackedSlot>,
}

impl Ready {
    fn append(&mut self, rows: &mut PackedSlots<Query>, slot: PackedSlot) {
        let Some(row) = rows.get_mut(slot) else {
            return;
        };
        if row.work().is_none() || self.first == Some(slot) || row.ready.prev.is_some() {
            return;
        }
        row.ready.prev = self.last;
        if let Some(last) = self.last.and_then(|at| rows.get_mut(at)) {
            last.ready.next = Some(slot);
        } else {
            self.first = Some(slot);
        }
        self.last = Some(slot);
    }

    fn remove(&mut self, rows: &mut PackedSlots<Query>, slot: PackedSlot) {
        let Some(row) = rows.get_mut(slot) else {
            return;
        };
        if self.first != Some(slot) && row.ready.prev.is_none() {
            return;
        }
        let Links { prev, next } = core::mem::take(&mut row.ready);
        if let Some(previous) = prev.and_then(|at| rows.get_mut(at)) {
            previous.ready.next = next;
        } else {
            self.first = next;
        }
        if let Some(following) = next.and_then(|at| rows.get_mut(at)) {
            following.ready.prev = prev;
        } else {
            self.last = prev;
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Work {
    slot: PackedSlot,
    kind: Kind,
    pub(super) bytes: usize,
}

pub(super) struct Queries<'a> {
    brand: Brand<'a>,
    rows: PackedSlots<Query>,
    // Both the logical serial and the big-endian wire ID increase at admission.
    // Keep one compact order for binary searches in either namespace.
    order: Vec<PackedSlot>,
    ready: Ready,
}

impl<'a> Queries<'a> {
    pub(super) fn new(brand: Brand<'a>, limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<PackedSlot>(limit)?;
        Ok(Self {
            brand,
            rows: PackedSlots::new(limit)?,
            order: Vec::new(),
            ready: Ready::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn admit(
        &mut self,
        id: GetId<'a>,
        message: ipc::Get<'_>,
        frame_bytes: usize,
        sources: &mut SourceBudget,
    ) -> Result<(), Error> {
        let source = GetSource::new(message, frame_bytes, sources)?;
        self.rows.reserve_slot()?;
        try_reserve_bounded(&mut self.order, self.rows.limit(), 1)?;
        let charge = source.charge();
        let slot = self
            .rows
            .insert_reserved(Query {
                serial: id.serial,
                source,
                known: KnownResults::default(),
                phase: Phase::New,
                ready: Links::default(),
            })
            .map_err(|rejected| rejected.reason)?;
        sources.charge_reserved(charge);
        self.order.push(slot);
        self.ready.append(&mut self.rows, slot);
        Ok(())
    }

    fn locate(&self, id: GetId<'a>) -> Result<(usize, PackedSlot), Error> {
        if id.brand != self.brand {
            return Err(Error::InvalidInput);
        }
        let index = self
            .order
            .binary_search_by_key(&Some(id.serial), |&slot| {
                self.rows.get(slot).map(|row| row.serial)
            })
            .map_err(|_| Error::Stale)?;
        Ok((index, self.order[index]))
    }

    fn row_mut(&mut self, slot: PackedSlot) -> Result<&mut Query, Error> {
        self.rows.get_mut(slot).ok_or(Error::Stale)
    }

    pub(super) fn request_id(&self, id: GetId<'a>) -> Result<ipc::RequestId, Error> {
        let (_, slot) = self.locate(id)?;
        self.rows
            .get(slot)
            .map(|row| row.source.wire)
            .ok_or(Error::Stale)
    }

    pub(super) fn known(
        &mut self,
        id: GetId<'a>,
        hashes: &[[u8; RESULT_HASH_BYTES]],
        limit: usize,
        sources: &mut SourceBudget,
    ) -> Result<(), Error> {
        let (_, slot) = self.locate(id)?;
        let row = self.row_mut(slot)?;
        if row.phase.stopping() {
            return Err(Error::Stale);
        }
        row.known.add(hashes, limit, sources)?;
        self.ready.append(&mut self.rows, slot);
        Ok(())
    }

    pub(super) fn stop(
        &mut self,
        id: GetId<'a>,
        sources: &mut SourceBudget,
    ) -> Result<Cancel, Error> {
        let (index, slot) = self.locate(id)?;
        let row = self.row_mut(slot)?;
        if row.phase == Phase::New {
            self.remove(index, slot, sources)?;
            return Ok(Cancel::BeforeIssue);
        }
        if !row.phase.stopping() {
            row.phase = Phase::StopReady;
            self.ready.append(&mut self.rows, slot);
        }
        Ok(Cancel::Draining)
    }

    pub(super) fn work(&self, frame_bytes: usize) -> Option<Work> {
        let slot = self.ready.first?;
        let row = self.rows.get(slot)?;
        let kind = row.work()?;
        let bytes = match kind {
            Kind::Start => row.source.wire_len(),
            Kind::Known => {
                ipc::CONTROL_FIXED_LEN + row.known_chunk(frame_bytes).len() * RESULT_HASH_BYTES
            }
            Kind::Stop => ipc::CONTROL_FIXED_LEN,
        };
        Some(Work { slot, kind, bytes })
    }

    pub(super) fn issue(
        &mut self,
        work: Work,
        frame_bytes: usize,
    ) -> Result<(Action<'a>, OwnedFrame), Error> {
        let brand = self.brand;
        let mut data = bytes(work.bytes)?;
        let row = self.row_mut(work.slot)?;
        let id = GetId {
            brand,
            serial: row.serial,
        };
        let action = match work.kind {
            Kind::Start => {
                row.source.request().encode(&mut data)?;
                row.phase = Phase::StartIssued;
                Action::Get(id)
            }
            Kind::Known => {
                let hashes = row.known_chunk(frame_bytes);
                let count = hashes.len();
                ipc::Known {
                    key: &row.source.key,
                    id: row.source.wire,
                    hashes: ipc::Hashes::new(hashes.as_flattened())?,
                }
                .encode(&mut data)?;
                row.known.mark_offered(count);
                Action::Known { get: id, count }
            }
            Kind::Stop => {
                ipc::Stop {
                    id: row.source.wire,
                    key: &row.source.key,
                }
                .encode(&mut data)?;
                row.phase = Phase::StopIssued;
                Action::Stop(id)
            }
        };
        self.ready.remove(&mut self.rows, work.slot);
        self.ready.append(&mut self.rows, work.slot);
        Ok((action, OwnedFrame::new(data)))
    }

    pub(super) fn start_written(&mut self, id: GetId<'a>) -> Result<(), Error> {
        let (_, slot) = self.locate(id)?;
        let row = self.row_mut(slot)?;
        match row.phase {
            Phase::StartIssued => row.phase = Phase::Live,
            Phase::StopReady | Phase::StopIssued => {}
            _ => return Err(Error::Stale),
        }
        Ok(())
    }

    pub(super) fn known_written(&self, id: GetId<'a>) -> Result<(), Error> {
        self.locate(id).map(|_| ())
    }

    pub(super) fn stop_written(
        &mut self,
        id: GetId<'a>,
        sources: &mut SourceBudget,
    ) -> Result<(), Error> {
        let (index, slot) = self.locate(id)?;
        if self.row_mut(slot)?.phase != Phase::StopIssued {
            return Err(Error::Stale);
        }
        self.remove(index, slot, sources)
    }

    fn remove(
        &mut self,
        index: usize,
        slot: PackedSlot,
        sources: &mut SourceBudget,
    ) -> Result<(), Error> {
        self.ready.remove(&mut self.rows, slot);
        let row = self
            .rows
            .remove_retaining_initial_capacity(slot)
            .ok_or(Error::Stale)?;
        self.order.remove(index);
        sources.release(row.source_charge());
        self.reclaim();
        Ok(())
    }

    pub(super) fn result_target(&self, result: &ipc::ResultMessage<'_>) -> Option<PackedSlot> {
        let index = self
            .order
            .binary_search_by_key(&Some(result.id.0), |&slot| {
                self.rows.get(slot).map(|row| row.source.wire.0)
            })
            .ok()?;
        let slot = self.order[index];
        let row = self.rows.get(slot)?;
        (row.phase == Phase::Live && row.source.matches(result)).then_some(slot)
    }

    pub(super) fn observe(
        &mut self,
        slot: PackedSlot,
        payload: &[u8],
        limit: usize,
        sources: &mut SourceBudget,
    ) -> Result<(GetId<'a>, ResultHistory), Error> {
        let brand = self.brand;
        let row = self.row_mut(slot)?;
        let history = row.known.observe(payload, limit, sources);
        Ok((
            GetId {
                brand,
                serial: row.serial,
            },
            history,
        ))
    }

    pub(super) fn lost(&mut self, sources: &mut SourceBudget) {
        self.ready = Ready::default();
        self.order.retain(|&slot| {
            let Some(row) = self.rows.get_mut(slot) else {
                return false;
            };
            if row.phase.stopping() {
                if let Some(query) = self.rows.remove_retaining_initial_capacity(slot) {
                    sources.release(query.source_charge());
                }
                return false;
            }
            row.phase = Phase::New;
            row.ready = Links::default();
            row.known.reset_offered();
            self.ready.append(&mut self.rows, slot);
            true
        });
        self.reclaim();
    }

    fn reclaim(&mut self) {
        self.rows.reclaim_sparse_capacity();
        // Retain the small initial lookup allocation for isolated GET churn.
        if self.order.is_empty() && self.order.capacity() > 4 {
            self.order = Vec::new();
        }
    }

    pub(super) fn close(&mut self, sources: &mut SourceBudget) {
        for row in self.rows.values() {
            sources.release(row.source_charge());
        }
        self.rows.clear();
        self.order = Vec::new();
        self.ready = Ready::default();
    }
}
