//! Original call ownership from query admission through its final write.

use super::{
    Fault, Peer, PeerId, Reply,
    reply::{CallState, Queued, ReplyPlan},
};
use gnunet_client::gns::WireId;
use gnunet_gns::{Failure, QueryId, Record};
use gnunet_resources::{
    PackedSlot, PackedSlotHeap, PackedSlots, SlotFifo, SlotLinks, try_reserve_bounded,
};
use std::collections::HashMap;
use tokio::time::Instant;

struct Call<'p, 'q> {
    peer: Option<PeerId<'p>>,
    wire: WireId,
    hard: Instant,
    state: CallState<'q>,
    owner: SlotLinks<Option<PackedSlot>>,
    offer: SlotLinks<Option<PackedSlot>>,
}

impl Call<'_, '_> {
    fn deadline(&self) -> Option<Instant> {
        matches!(self.state, CallState::Ready(_)).then_some(self.hard)
    }

    fn owner(&mut self) -> &mut SlotLinks<Option<PackedSlot>> {
        &mut self.owner
    }

    fn offer(&mut self) -> &mut SlotLinks<Option<PackedSlot>> {
        &mut self.offer
    }
}

pub(super) struct Owned<'p> {
    peer: PeerId<'p>,
    calls: SlotFifo<Option<PackedSlot>>,
    blocked: SlotFifo<Option<PackedSlot>>,
    pub(super) cancel_errors: Vec<Fault>,
}

impl<'p> Owned<'p> {
    pub(super) fn new(peer: PeerId<'p>) -> Self {
        Self {
            peer,
            calls: SlotFifo::new(Some(peer.slot)),
            blocked: SlotFifo::new(Some(peer.slot)),
            cancel_errors: Vec::new(),
        }
    }

    pub(super) fn peer(&self) -> PeerId<'p> {
        self.peer
    }

    pub(super) fn len(&self) -> usize {
        self.calls.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }
}

pub(super) struct Calls<'p, 'q> {
    rows: PackedSlots<Call<'p, 'q>>,
    resolving: HashMap<u32, PackedSlot>,
    offers: SlotFifo<Option<PackedSlot>>,
    deadlines: PackedSlotHeap,
}

fn query_slot(query: QueryId<'_>) -> u32 {
    query.slot().offset() as u32
}

pub(super) enum AdmissionError {
    Storage(Fault),
    Query(Fault),
}

impl From<Fault> for AdmissionError {
    fn from(error: Fault) -> Self {
        Self::Storage(error)
    }
}

impl<'p, 'q> Calls<'p, 'q> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            resolving: HashMap::new(),
            offers: SlotFifo::new(None),
            deadlines: PackedSlotHeap::default(),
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

    pub(super) fn admit(
        &mut self,
        owner: &mut Owned<'p>,
        wire: WireId,
        hard: Instant,
        per_peer: usize,
        start: impl FnOnce() -> Result<QueryId<'q>, Fault>,
    ) -> Result<QueryId<'q>, AdmissionError> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        self.deadlines.reserve(entry.slot(), limit)?;
        self.resolving.try_reserve(1).map_err(|_| Fault::Capacity)?;
        try_reserve_bounded(&mut owner.cancel_errors, per_peer, owner.calls.len() + 1)?;
        let query = start().map_err(AdmissionError::Query)?;
        let (slot, rows) = entry.insert_with_table(Call {
            peer: Some(owner.peer()),
            wire,
            hard,
            state: CallState::Resolving(query),
            owner: SlotLinks::default(),
            offer: SlotLinks::default(),
        });
        owner.calls.schedule(rows, slot, Call::owner);
        let previous = self.resolving.insert(query_slot(query), slot);
        debug_assert!(previous.is_none(), "one original call owns the query");
        Ok(query)
    }

    pub(super) fn resolve(
        &mut self,
        query: QueryId<'q>,
        take: impl FnOnce() -> Result<Option<Result<Vec<Record>, Failure>>, Fault>,
    ) -> Result<(), Fault> {
        let Some(&slot) = self.resolving.get(&query_slot(query)) else {
            return Ok(()); // a completion for another Manager consumer
        };
        let call = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        if call.state.query() != Some(query) {
            return Ok(());
        }
        let result = take()?.ok_or(Fault::NotReady)?;
        let attached = call.peer.is_some();
        if attached {
            call.state = CallState::Ready(ReplyPlan::new(result));
        }
        self.forget_query(query);
        if attached {
            self.enqueue_ready(slot);
        } else {
            self.remove(slot)?;
        }
        Ok(())
    }

    pub(super) fn next_deadline(&self) -> Option<(Instant, PeerId<'p>)> {
        let (at, slot) = self.deadlines.first(&self.rows, Call::deadline)?;
        Some((at, self.rows.get(slot)?.peer?))
    }

    fn enqueue_ready(&mut self, slot: PackedSlot) {
        self.deadlines.update(&self.rows, slot, Call::deadline);
        self.offers.schedule(&mut self.rows, slot, Call::offer);
    }

    pub(super) fn next_offer(&mut self) -> Option<(PackedSlot, PeerId<'p>, WireId)> {
        let slot = self.offers.pop(&mut self.rows, Call::offer)?;
        let call = self.rows.get(slot)?;
        Some((slot, call.peer?, call.wire))
    }

    pub(super) fn offer(
        &mut self,
        slot: PackedSlot,
        peer: &mut Peer<'p>,
    ) -> Result<Option<Queued>, Fault> {
        let call = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        if call.peer != Some(peer.id()) {
            return Err(Fault::Stale);
        }
        let origin = Reply {
            wire: call.wire,
            hard: call.hard,
            call: Some(slot),
        };
        let result = match call.state.try_queue(peer, origin) {
            Ok(result) => result,
            Err(error) => {
                self.offers.schedule(&mut self.rows, slot, Call::offer);
                return Err(error);
            }
        };
        if result.is_some() {
            self.deadlines.update(&self.rows, slot, Call::deadline);
        } else {
            peer.calls
                .blocked
                .schedule(&mut self.rows, slot, Call::offer);
        }
        Ok(result)
    }

    pub(super) fn written(&mut self, slot: PackedSlot, peer: &mut Peer<'p>) -> Result<(), Fault> {
        let call = self.rows.get(slot).ok_or(Fault::Stale)?;
        if call.peer != Some(peer.id()) || !matches!(call.state, CallState::Queued) {
            return Err(Fault::Stale);
        }
        peer.calls.calls.remove(&mut self.rows, slot, Call::owner);
        self.remove(slot)?;
        if peer.calls.is_empty() {
            gnunet_resources::reclaim_sparse(&mut peer.calls.cancel_errors);
        }
        Ok(())
    }

    pub(super) fn released_output(&mut self, peer: &mut Peer<'p>) {
        while let Some(slot) = peer.calls.blocked.pop(&mut self.rows, Call::offer) {
            self.offers.schedule(&mut self.rows, slot, Call::offer);
        }
    }

    pub(super) fn disconnect(
        &mut self,
        owner: &mut Owned<'p>,
        mut cancel: impl FnMut(QueryId<'q>) -> Result<(), Fault>,
    ) -> Result<(), Fault> {
        while let Some(slot) = owner.blocked.pop(&mut self.rows, Call::offer) {
            owner.calls.remove(&mut self.rows, slot, Call::owner);
            self.remove(slot)?;
        }
        while let Some(slot) = owner.calls.pop(&mut self.rows, Call::owner) {
            let call = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
            if let Some(query) = call.state.query() {
                call.peer = None;
                if let Err(error) = cancel(query) {
                    owner.cancel_errors.push(error);
                }
            } else {
                self.offers.remove(&mut self.rows, slot, Call::offer);
                self.remove(slot)?;
            }
        }
        Ok(())
    }

    /// Once the manager is quiescent, drain detached query results without a clock.
    pub(super) fn drain(
        &mut self,
        mut take: impl FnMut(QueryId<'q>) -> Result<bool, Fault>,
    ) -> Result<(), Fault> {
        let mut pos = 0;
        while let Some((slot, call)) = self.rows.at(pos) {
            debug_assert!(call.peer.is_none(), "shutdown drains only detached calls");
            if let Some(query) = call.state.query() {
                if !take(query)? {
                    pos += 1;
                    continue;
                }
                self.forget_query(query);
            }
            self.remove(slot)?;
        }
        Ok(())
    }

    fn forget_query(&mut self, query: QueryId<'_>) {
        self.resolving.remove(&query_slot(query));
        let len = self.resolving.len();
        if len == 0 {
            self.resolving = HashMap::new();
        } else if len <= self.resolving.capacity() / 4 {
            self.resolving.shrink_to(2 * len);
        }
    }

    fn remove(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        self.rows
            .remove_retaining_initial_capacity(slot)
            .ok_or(Fault::Stale)?;
        self.deadlines.remove(&self.rows, slot, Call::deadline);
        self.rows.reclaim_sparse_capacity();
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn contains(&self, slot: PackedSlot) -> bool {
        self.rows.get(slot).is_some()
    }

    #[cfg(test)]
    pub(super) fn insert_prepared(
        &mut self,
        peer: &mut Peer<'p>,
        wire: WireId,
        hard: Instant,
        plan: ReplyPlan,
    ) -> Result<PackedSlot, Fault> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        self.deadlines.reserve(entry.slot(), limit)?;
        let slot = entry.insert(Call {
            peer: Some(peer.id()),
            wire,
            hard,
            state: CallState::Ready(plan),
            owner: SlotLinks::default(),
            offer: SlotLinks::default(),
        });
        peer.calls.calls.schedule(&mut self.rows, slot, Call::owner);
        self.enqueue_ready(slot);
        Ok(slot)
    }
}
