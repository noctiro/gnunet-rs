//! Active discovery rows and their indexes. Native receipts keep their own
//! identity across row reuse independently of these scheduling slots.

use super::{Client, Operation, Peer, PeerId, ProtocolError, Round, minimum, present};
use gnunet_resources::{
    PackedSlot, PackedSlotHeap, PackedSlotSet, PackedSlots, reclaim_sparse, reclaim_sparse_above,
    try_reserve_bounded,
};
use gnunet_service_runtime::readiness::ReadySlots;
use std::ops::{Index, IndexMut};
use tokio::time::Instant;

pub(super) struct Peers<'id> {
    rows: PackedSlots<Peer<'id>>,
    by_peer: Vec<PackedSlot>,
    queries: Vec<(u64, PackedSlot)>,
    hard: PackedSlotHeap,
    timers: PackedSlotHeap,
    cache_blocked: PackedSlotSet,
}

impl<'id> Peers<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, ProtocolError> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_peer: Vec::new(),
            queries: Vec::new(),
            hard: PackedSlotHeap::default(),
            timers: PackedSlotHeap::default(),
            cache_blocked: PackedSlotSet::new(limit)?,
        })
    }

    pub(super) fn limit(&self) -> usize {
        self.rows.limit()
    }

    pub(super) fn find(&self, peer: PeerId) -> Result<PackedSlot, usize> {
        self.by_peer
            .binary_search_by_key(&Some(peer), |&slot| self.get(slot).map(|p| p.peer))
            .map(|rank| self.by_peer[rank])
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer<'id>> {
        self.rows.get(slot)
    }

    pub(super) fn at(&self, index: usize) -> Option<PackedSlot> {
        self.rows.at(index).map(|(slot, _)| slot)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (PackedSlot, &Peer<'id>)> {
        self.rows.iter()
    }

    pub(super) fn reserve(&mut self, ready: &ReadySlots) -> Result<PackedSlot, ProtocolError> {
        let slot = self.rows.reserve_slot()?;
        let limit = self.limit();
        ready.reserve(slot.after())?;
        self.hard.reserve(slot, limit)?;
        self.timers.reserve(slot, limit)?;
        self.cache_blocked.reserve(slot)?;
        try_reserve_bounded(&mut self.by_peer, limit, 1)?;
        let extra = self.rows.len() + 1 - self.queries.len();
        try_reserve_bounded(&mut self.queries, limit, extra)?;
        Ok(slot)
    }

    pub(super) fn insert_reserved<E: From<ProtocolError>>(
        &mut self,
        rank: usize,
        build: impl FnOnce(PackedSlot) -> Result<Peer<'id>, E>,
    ) -> Result<PackedSlot, E> {
        let slot = self.rows.insert_reserved_with(build)?;
        self.by_peer.insert(rank, slot);
        self.hard.attach(slot);
        self.timers.attach(slot);
        Ok(slot)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) {
        if let Ok(rank) = self
            .by_peer
            .binary_search_by_key(&Some(self[slot].peer), |&s| self.get(s).map(|p| p.peer))
        {
            self.by_peer.remove(rank);
        }
        let _removed = self.rows.remove_retaining_initial_capacity(slot);
        self.hard.remove(&self.rows, slot, |p| p.hard_at);
        self.timers.remove(&self.rows, slot, |p| p.wake_at);
        self.cache_blocked.remove(slot);
        self.cache_blocked.reclaim(self.rows.extent());
        self.rows.reclaim_sparse_capacity();
        reclaim_sparse(&mut self.by_peer);
        reclaim_sparse_above(&mut self.queries, self.rows.len().max(4));
    }

    pub(super) fn last(&self) -> Option<PackedSlot> {
        self.rows.last_slot()
    }

    pub(super) fn set_query(&mut self, slot: PackedSlot, round: Option<Round<'id>>) {
        let old = self[slot].query;
        if old.map(|r| r.operation) != round.map(|r| r.operation) {
            if let Some(old) = old
                && let Ok(rank) = self
                    .queries
                    .binary_search_by_key(&old.operation.diagnostic(), |&(key, _)| key)
            {
                self.queries.remove(rank);
            }
            if let Some(round) = round {
                let key = round.operation.diagnostic();
                let rank = self.queries.partition_point(|&(other, _)| other < key);
                self.queries.insert(rank, (key, slot));
            }
        }
        self[slot].query = round;
    }

    pub(super) fn query_slot(&self, operation: Operation<'id>) -> Option<PackedSlot> {
        let rank = self
            .queries
            .binary_search_by_key(&operation.diagnostic(), |&(key, _)| key)
            .ok()?;
        let slot = self.queries[rank].1;
        (self[slot].query?.operation == operation).then_some(slot)
    }

    pub(super) fn query_at(&self, position: usize) -> Option<PackedSlot> {
        self.queries.get(position).map(|&(_, slot)| slot)
    }

    pub(super) fn refresh(&mut self, slot: PackedSlot, query: &Client<'id>) {
        let p = &mut self[slot];
        let monitor_hard = p
            .client
            .as_ref()
            .filter(|client| client.pending() != 0)
            .and_then(|_| p.monitor_hard());
        let query_hard = p
            .query
            .filter(|r| present(query, r.operation))
            .and_then(Round::hard);
        let hard = minimum(monitor_hard, query_hard);
        let wake = minimum(
            minimum(p.idle_at, p.retry_work),
            minimum(
                p.guard.allocation_retry,
                if p.is_desired() {
                    minimum(
                        p.query.is_none().then_some(p.retry_query).flatten(),
                        (p.monitor.is_none() && p.client.as_ref().is_some_and(Client::is_idle))
                            .then_some(p.retry_monitor)
                            .flatten(),
                    )
                } else {
                    None
                },
            ),
        );
        let hard_changed = p.hard_at != hard;
        let wake_changed = p.wake_at != wake;
        p.hard_at = hard;
        p.wake_at = wake;
        if hard_changed {
            self.hard.update(&self.rows, slot, |p| p.hard_at);
        }
        if wake_changed {
            self.timers.update(&self.rows, slot, |p| p.wake_at);
        }
    }

    pub(super) fn next_hard(&self) -> Option<(Instant, PackedSlot)> {
        self.hard.first(&self.rows, |p| p.hard_at)
    }

    pub(super) fn next_timer(&self) -> Option<Instant> {
        self.timers
            .first(&self.rows, |p| p.wake_at)
            .map(|(at, _)| at)
    }

    pub(super) fn schedule_due(&mut self, now: Instant, quantum: usize, ready: &ReadySlots) {
        for _ in 0..quantum {
            let Some((_, slot)) = self
                .timers
                .first(&self.rows, |p| p.wake_at)
                .filter(|&(at, _)| at <= now)
            else {
                break;
            };
            self[slot].wake_at = None;
            self.timers.update(&self.rows, slot, |p| p.wake_at);
            ready.schedule(slot.after());
        }
    }

    pub(super) fn block_cache(&mut self, slot: PackedSlot, blocked: bool) {
        if blocked {
            self.cache_blocked.insert_reserved(slot);
        } else {
            self.cache_blocked.remove(slot);
        }
    }

    pub(super) fn has_cache_waiters(&self) -> bool {
        self.cache_blocked.first().is_some()
    }

    pub(super) fn cache_room(&mut self, ready: &ReadySlots) {
        while let Some(slot) = self.cache_blocked.first() {
            self.cache_blocked.remove(slot);
            ready.schedule(slot.after());
        }
    }
}

impl<'id> Index<PackedSlot> for Peers<'id> {
    type Output = Peer<'id>;

    #[expect(
        clippy::expect_used,
        reason = "indexes contain only admitted live slots"
    )]
    fn index(&self, slot: PackedSlot) -> &Self::Output {
        self.rows.get(slot).expect("live discovery row")
    }
}

impl IndexMut<PackedSlot> for Peers<'_> {
    #[expect(
        clippy::expect_used,
        reason = "indexes contain only admitted live slots"
    )]
    fn index_mut(&mut self, slot: PackedSlot) -> &mut Self::Output {
        self.rows.get_mut(slot).expect("live discovery row")
    }
}
