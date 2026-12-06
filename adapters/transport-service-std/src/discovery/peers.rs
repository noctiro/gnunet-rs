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

pub(super) enum Desire {
    Renewed(PackedSlot),
    Admitted(PackedSlot),
}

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

    fn position(&self, peer: &PeerId) -> Result<usize, usize> {
        self.by_peer
            .binary_search_by(|&slot| self[slot].peer.cmp(peer))
    }

    pub(super) fn find(&self, peer: &PeerId) -> Option<PackedSlot> {
        self.position(peer).ok().map(|rank| self.by_peer[rank])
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

    pub(super) fn desire(
        &mut self,
        peer: PeerId,
        idle_at: Instant,
        ready: &ReadySlots,
    ) -> Result<Desire, ProtocolError> {
        let rank = match self.position(&peer) {
            Ok(rank) => {
                let slot = self.by_peer[rank];
                let row = &mut self[slot];
                if !row.is_desired() {
                    return Err(ProtocolError::WouldBlock);
                }
                row.idle_at = Some(idle_at);
                return Ok(Desire::Renewed(slot));
            }
            Err(rank) => rank,
        };
        let limit = self.limit();
        let extra = self.rows.len() + 1 - self.queries.len();
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        self.hard.reserve(slot, limit)?;
        self.timers.reserve(slot, limit)?;
        self.cache_blocked.reserve(slot)?;
        try_reserve_bounded(&mut self.by_peer, limit, 1)?;
        try_reserve_bounded(&mut self.queries, limit, extra)?;
        let wake = ready.register(slot.after())?;
        let slot = entry.insert(Peer::new(peer, wake, idle_at));
        self.by_peer.insert(rank, slot);
        Ok(Desire::Admitted(slot))
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Result<(), ProtocolError> {
        let row = self.rows.get(slot).ok_or(ProtocolError::Stale)?;
        let rank = self.position(&row.peer).map_err(|_| ProtocolError::Stale)?;
        if self.by_peer[rank] != slot {
            return Err(ProtocolError::Stale);
        }
        self.set_query(slot, None)?;
        self.by_peer.remove(rank);
        let _removed = self.rows.remove_retaining_initial_capacity(slot);
        self.hard.remove(&self.rows, slot, |p| p.hard_at);
        self.timers.remove(&self.rows, slot, |p| p.wake_at);
        self.cache_blocked.remove(slot);
        self.cache_blocked.reclaim(self.rows.extent());
        self.rows.reclaim_sparse_capacity();
        reclaim_sparse(&mut self.by_peer);
        reclaim_sparse_above(&mut self.queries, self.rows.len().max(4));
        Ok(())
    }

    pub(super) fn clear(&mut self, mut close: impl FnMut(&mut Peer<'id>)) {
        // Permanent shutdown must visit every original client even if an index
        // cannot be used to retire rows individually.
        for row in self.rows.values_mut() {
            close(row);
        }
        self.rows.clear();
        self.by_peer = Vec::new();
        self.queries = Vec::new();
        self.hard = PackedSlotHeap::default();
        self.timers = PackedSlotHeap::default();
        self.cache_blocked.clear();
    }

    pub(super) fn set_query(
        &mut self,
        slot: PackedSlot,
        round: Option<Round<'id>>,
    ) -> Result<(), ProtocolError> {
        let row = self.rows.get_mut(slot).ok_or(ProtocolError::Stale)?;
        let old = row.query.map(|r| r.operation);
        let new = round.map(|r| r.operation);
        let old_rank = if let Some(operation) = old {
            let rank =
                query_position(&self.queries, operation).map_err(|_| ProtocolError::Stale)?;
            if self.queries[rank].1 != slot {
                return Err(ProtocolError::Stale);
            }
            Some(rank)
        } else {
            None
        };
        if old != new {
            // Admission reserves one entry for each live row. Validate both
            // sides before changing either, and never grow the vector here.
            let insert = if let Some(operation) = new {
                let Err(rank) = query_position(&self.queries, operation) else {
                    return Err(ProtocolError::Conflict);
                };
                if old_rank.is_none() && self.queries.len() == self.queries.capacity() {
                    return Err(ProtocolError::Capacity);
                }
                let rank = rank - usize::from(old_rank.is_some_and(|old| old < rank));
                Some((rank, operation.diagnostic()))
            } else {
                None
            };
            if let Some(rank) = old_rank {
                self.queries.remove(rank);
            }
            if let Some((rank, key)) = insert {
                self.queries.insert(rank, (key, slot));
            }
        }
        row.query = round;
        Ok(())
    }

    pub(super) fn query_slot(&self, operation: Operation<'id>) -> Option<PackedSlot> {
        let rank = query_position(&self.queries, operation).ok()?;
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

fn query_position(queries: &[(u64, PackedSlot)], operation: Operation<'_>) -> Result<usize, usize> {
    queries.binary_search_by_key(&operation.diagnostic(), |&(key, _)| key)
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

#[cfg(test)]
mod tests;
