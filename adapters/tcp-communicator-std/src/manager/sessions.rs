//! Stable peer slots with indexes for readiness, deadlines and retirement.
mod indexes;
#[cfg(test)]
mod tests;

use super::{
    HandshakeBounds, HostError, Key, Peer,
    drive::PeerTask,
    history::{ReplayClaimId, replay_closing},
};
use crate::peer::input::Scratch;
use gnunet_resources::{
    PackedSlot, PackedSlots, reclaim_sparse_above, reclaim_sparse_deque, try_reserve_bounded,
    try_reserve_bounded_deque,
};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_tcp_communicator_core::{metrics::Metrics, session::Phase};
use gnunet_types::{Error, Rejected};
use indexes::Indexes;
use std::{
    collections::VecDeque,
    num::NonZeroU32,
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Waker},
};
use tokio::time::{Instant, Sleep, sleep_until};

pub(super) struct Row<'a> {
    pub(super) key: Key,
    pub(super) peer: Peer<'a>,
    pub(super) task: PeerTask,
    logical_at: Option<u64>,
    callbacks: usize,
    // A retained claim names the original authenticated peer. Drained claims
    // keep their callback holds but need no further close request.
    replay_witness: Option<ReplayClaimId>,
    deferred: Option<NonZeroU32>,
}

pub(super) struct ReadyPeer {
    pub(super) slot: PackedSlot,
    pub(super) wake: Waker,
}

impl Row<'_> {
    fn retain_callback(&mut self) {
        // Each hold has a distinct row in one of two layout-bounded collections.
        self.callbacks += 1;
    }

    fn release_callback(&mut self) -> Result<(), Error> {
        self.callbacks = self.callbacks.checked_sub(1).ok_or(Error::Conflict)?;
        Ok(())
    }

    fn native_target(&self) -> Option<(Instant, Key)> {
        Some((self.peer.initial?.hard(), self.key))
    }

    fn proto_target(&self) -> Option<(u64, Key)> {
        Some((self.peer.initial?.until(), self.key))
    }

    fn logical_target(&self) -> Option<(u64, Key)> {
        Some((self.logical_at?, self.key))
    }

    fn retirement_key(&self) -> Option<Key> {
        (self.callbacks == 0 && self.peer.core.phase() == Phase::Closed).then_some(self.key)
    }
}

pub(super) struct Sessions<'a> {
    rows: PackedSlots<Row<'a>>,
    // Admission order supports binary lookup by session key or TRANSPORT queue.
    // Readiness and deadline indexes name stable slots directly.
    order: VecDeque<PackedSlot>,
    ready: ReadySlots,
    deferred: Vec<PackedSlot>,
    indexes: Indexes,
    native_alarm: Option<Pin<Box<Sleep>>>,
    metrics: Metrics,
    reannouncing: usize,
}

impl<'a> Sessions<'a> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        let indexes = Indexes::new(limit)?;
        Ok(Self::empty(
            PackedSlots::new(limit)?,
            ReadySlots::new(limit)?,
            indexes,
        ))
    }

    fn empty(rows: PackedSlots<Row<'a>>, ready: ReadySlots, indexes: Indexes) -> Self {
        Self {
            rows,
            order: VecDeque::new(),
            ready,
            deferred: Vec::new(),
            indexes,
            native_alarm: None,
            metrics: Metrics::default(),
            reannouncing: 0,
        }
    }

    #[expect(
        clippy::result_large_err,
        reason = "A refused generation change returns the original session table and indexes"
    )]
    pub(super) fn into_empty<'next>(self) -> Result<Sessions<'next>, Rejected<Self>> {
        if !self.rows.is_empty() {
            return Err(Rejected {
                reason: Error::WouldBlock,
                value: self,
            });
        }
        let rows = match PackedSlots::new(self.limit()) {
            Ok(rows) => rows,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: self,
                });
            }
        };
        Ok(Sessions {
            metrics: self.metrics,
            ..Sessions::empty(rows, self.ready, self.indexes)
        })
    }

    pub(super) fn limit(&self) -> usize {
        self.rows.limit()
    }

    pub(super) fn len(&self) -> usize {
        self.order.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub(super) fn is_quiescent(&self) -> bool {
        self.iter().all(|row| {
            let peer = &row.peer;
            peer.core.phase() == Phase::Closed
                && peer.sends.is_empty()
                && peer.pending_send.is_none()
        })
    }

    pub(super) fn metrics(&self) -> Metrics {
        self.metrics
    }

    pub(super) fn reannounced(&self) -> bool {
        self.reannouncing == 0
    }

    fn reserve_order(&mut self) -> Result<(), Error> {
        let limit = self.limit();
        try_reserve_bounded_deque(&mut self.order, limit, 1)?;
        let slots = self.order.len() + 1 - self.deferred.len();
        try_reserve_bounded(&mut self.deferred, limit, slots)
    }

    pub(super) fn insert<T>(
        &mut self,
        key: Key,
        value: T,
        build: impl FnOnce(T) -> Peer<'a>,
    ) -> Result<(), Rejected<T>> {
        if let Err(reason) = self.reserve_order() {
            return Err(Rejected { reason, value });
        }
        let limit = self.limit();
        let entry = match self.rows.reserve_entry() {
            Ok(entry) => entry,
            Err(reason) => return Err(Rejected { reason, value }),
        };
        let slot = entry.slot();
        if let Err(reason) = self.indexes.reserve(slot, limit) {
            return Err(Rejected { reason, value });
        }
        if let Err(reason) = self.ready.register(slot.offset()).map(drop) {
            return Err(Rejected { reason, value });
        }
        let peer = build(value);
        self.metrics.add_active(peer.core.metrics());
        self.reannouncing += usize::from(peer.reannounce);
        entry.insert(Row {
            key,
            peer,
            task: PeerTask::Connect,
            logical_at: None,
            callbacks: 0,
            replay_witness: None,
            deferred: None,
        });
        self.indexes.attach(slot);
        debug_assert!(self.order.back().is_none_or(|&previous| {
            let row = self.live(previous);
            row.key < key && row.peer.qid < self.live(slot).peer.qid
        }));
        self.refresh(slot, None);
        self.order.push_back(slot);
        Ok(())
    }

    pub(super) fn position(&self, key: Key) -> Result<usize, Error> {
        self.order
            .binary_search_by_key(&key, |&slot| self.live(slot).key)
            .map_err(|_| Error::Stale)
    }

    pub(super) fn get(&self, key: Key) -> Result<&Peer<'a>, Error> {
        Ok(&self.row(self.position(key)?).peer)
    }

    pub(super) fn get_mut(&mut self, key: Key) -> Result<Edit<'_, 'a>, Error> {
        let position = self.position(key)?;
        Ok(self.edit(position))
    }

    pub(super) fn position_of_queue(&self, qid: u32) -> Option<usize> {
        self.order
            .binary_search_by_key(&qid, |&slot| self.live(slot).peer.qid)
            .ok()
    }

    pub(super) fn row(&self, position: usize) -> &Row<'a> {
        self.live(self.order[position])
    }

    pub(super) fn edit(&mut self, position: usize) -> Edit<'_, 'a> {
        self.edit_slot(self.order[position], Mutation::External)
    }

    pub(super) fn ready_row(&self, slot: PackedSlot) -> &Row<'a> {
        self.live(slot)
    }

    pub(super) fn drive_slot(&mut self, slot: PackedSlot) -> Edit<'_, 'a> {
        self.edit_slot(slot, Mutation::Polling)
    }

    pub(super) fn begin_turn(&mut self, now: u64, owner: &Waker) {
        // A deferred effect waits on shared capacity or replay progress. The
        // next owner poll retries it, but it does not wake the owner on its own.
        for slot in self.deferred.drain(..) {
            let row = Self::occupied_mut(&mut self.rows, slot);
            row.deferred = None;
            self.ready.schedule(slot.offset());
        }
        if let Some((slot, at)) = self.indexes.logical(&self.rows)
            && now >= at
        {
            self.ready.schedule(slot.offset());
        }
        self.ready.begin(owner);
    }

    pub(super) fn pop_ready(&self) -> Option<ReadyPeer> {
        let (slot, wake) = self.ready.pop_with_waker()?;
        Some(ReadyPeer {
            slot: PackedSlot::from_offset(slot)?,
            wake,
        })
    }

    pub(super) fn ready_again(&self) -> bool {
        self.ready.is_pending()
    }

    pub(super) fn continue_with(&mut self, slot: PackedSlot, task: PeerTask) {
        self.live_mut(slot).task = task;
        self.schedule(slot);
    }

    pub(super) fn trim_idle_storage(&mut self, slot: PackedSlot, scratch: &mut Scratch) {
        self.live_mut(slot).peer.trim_idle_storage(scratch);
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        if !matches!(
            self.live(slot).peer.core.phase(),
            Phase::Detached | Phase::Closed
        ) {
            self.ready.schedule(slot.offset());
        }
    }

    pub(super) fn defer(&mut self, slot: PackedSlot) {
        debug_assert!(self.live(slot).deferred.is_none());
        debug_assert!(self.deferred.len() < self.deferred.capacity());
        self.deferred.push(slot);
        self.live_mut(slot).deferred = NonZeroU32::new(self.deferred.len() as u32);
    }

    fn remove_deferred(&mut self, slot: PackedSlot) {
        if let Some(position) = self.live_mut(slot).deferred.take() {
            let index = position.get() as usize - 1;
            self.deferred.swap_remove(index);
            if let Some(&moved) = self.deferred.get(index) {
                self.live_mut(moved).deferred = Some(position);
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Row<'a>> {
        self.order.iter().map(|&slot| self.live(slot))
    }

    pub(super) fn after(&self, mark: Key) -> impl Iterator<Item = &Row<'a>> {
        let first = self
            .order
            .partition_point(|&slot| self.live(slot).key <= mark);
        self.order.range(first..).map(|&slot| self.live(slot))
    }

    pub(super) fn next_retirement(&self) -> Option<Key> {
        let slot = self.indexes.retirement()?;
        Some(self.live(slot).key)
    }

    pub(super) fn take_replay_close(&mut self) -> Result<Option<ReplayClaimId>, Error> {
        let Some(slot) = self.indexes.replay_close() else {
            return Ok(None);
        };
        let original = self.live(slot).replay_witness.ok_or(Error::Conflict)?;
        self.indexes.update_replay_close(&self.rows, slot, false);
        Ok(Some(original))
    }

    fn queue_replay_close(&mut self, slot: PackedSlot) {
        self.indexes.update_replay_close(&self.rows, slot, true);
    }

    pub(super) fn retire(&mut self, position: usize) -> Result<Peer<'a>, Error> {
        let &slot = self.order.get(position).ok_or(Error::Stale)?;
        let row = self.live(slot);
        if row.retirement_key().is_none() {
            return Err(Error::WouldBlock);
        }
        debug_assert!(row.replay_witness.is_none());
        self.ready.remove(slot.offset());
        self.remove_deferred(slot);
        let removed = self.rows.remove(slot).ok_or(Error::Conflict)?;
        let removed_slot = self.order.remove(position);
        debug_assert_eq!(removed_slot, Some(slot));
        self.indexes.update_retirement(&self.rows, slot, false);
        self.indexes.forget(slot, self.rows.extent());
        self.reannouncing -= usize::from(removed.peer.reannounce);
        // Closed sessions already withdrew their queues. Their lifetime counts stay.
        if self.order.is_empty() {
            self.order = VecDeque::new();
            self.deferred = Vec::new();
            self.native_alarm = None;
        } else {
            self.rows.reclaim_sparse_capacity();
            reclaim_sparse_deque(&mut self.order);
            // Any live peer can defer once, without allocating during polling.
            if self.order.len() <= self.deferred.capacity() / 4 {
                reclaim_sparse_above(&mut self.deferred, self.order.len() * 2);
            }
        }
        Ok(removed.peer)
    }

    #[expect(
        clippy::expect_used,
        reason = "only live order and heaps name occupied slots"
    )]
    fn live(&self, slot: PackedSlot) -> &Row<'a> {
        self.rows.get(slot).expect("occupied TCP slot")
    }

    fn live_mut(&mut self, slot: PackedSlot) -> &mut Row<'a> {
        Self::occupied_mut(&mut self.rows, slot)
    }

    #[expect(
        clippy::expect_used,
        reason = "edit and deferred queue only name occupied slots"
    )]
    fn occupied_mut<'s>(rows: &'s mut PackedSlots<Row<'a>>, slot: PackedSlot) -> &'s mut Row<'a> {
        rows.get_mut(slot).expect("occupied TCP slot")
    }

    fn edit_slot(&mut self, slot: PackedSlot, mutation: Mutation) -> Edit<'_, 'a> {
        let peer = &self.live(slot).peer;
        let initial = peer.initial;
        let metrics = peer.core.metrics();
        let reannounce = peer.reannounce;
        let was_replay_closing = replay_closing(peer.core.phase());
        Edit {
            sessions: self,
            slot,
            initial,
            metrics,
            reannounce,
            was_replay_closing,
            mutation,
        }
    }

    fn refresh(&mut self, slot: PackedSlot, was_initial: Option<HandshakeBounds>) {
        let row = self.live_mut(slot);
        let logical = if row.peer.core.phase() == Phase::Closed {
            row.peer.initial = None;
            None
        } else {
            row.peer.core.deadline().filter(|&at| at != u64::MAX)
        };
        let initial_changed = row.peer.initial != was_initial;
        let logical_changed = row.logical_at != logical;
        row.logical_at = logical;
        let eligible = row.retirement_key().is_some();
        if initial_changed {
            self.indexes.update_initial(&self.rows, slot);
        }
        if logical_changed {
            self.indexes.update_logical(&self.rows, slot);
        }
        self.indexes.update_retirement(&self.rows, slot, eligible);
    }

    pub(super) fn logical_target(&self) -> Option<u64> {
        self.indexes.logical(&self.rows).map(|(_, at)| at)
    }

    fn expire(&mut self, slot: PackedSlot) -> (Key, HostError) {
        let key = self.live(slot).key;
        (key, self.edit_slot(slot, Mutation::External).expire_proto())
    }

    pub(super) fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<(Key, HostError)> {
        let Some((slot, at)) = self.indexes.native(&self.rows) else {
            self.native_alarm = None;
            return None;
        };
        if Instant::now() >= at {
            return Some(self.expire(slot));
        }
        let alarm = self
            .native_alarm
            .get_or_insert_with(|| Box::pin(sleep_until(at)));
        if alarm.deadline() != at {
            alarm.as_mut().reset(at);
        }
        alarm
            .as_mut()
            .poll(cx)
            .is_ready()
            .then(|| self.expire(slot))
    }

    pub(super) fn expire_before_io(&mut self, now: u64) -> Option<(Key, HostError)> {
        // Sampling canonical time may have crossed the original native bound.
        if let Some((slot, at)) = self.indexes.native(&self.rows)
            && Instant::now() >= at
        {
            return Some(self.expire(slot));
        }
        let (slot, at) = self.indexes.proto(&self.rows)?;
        (now >= at).then(|| self.expire(slot))
    }
}

enum Mutation {
    Polling,
    External,
}

// Reindex deadlines and account for observations even when a mutation returns early.
pub(super) struct Edit<'s, 'a> {
    sessions: &'s mut Sessions<'a>,
    slot: PackedSlot,
    initial: Option<HandshakeBounds>,
    metrics: Metrics,
    reannounce: bool,
    was_replay_closing: bool,
    mutation: Mutation,
}

impl Edit<'_, '_> {
    pub(super) fn key(&self) -> Key {
        self.sessions.live(self.slot).key
    }

    pub(super) fn retain_callback(&mut self) {
        self.sessions.live_mut(self.slot).retain_callback();
    }

    pub(super) fn release_callback(&mut self) -> Result<(), Error> {
        self.sessions.live_mut(self.slot).release_callback()
    }

    pub(super) fn retain_replay(&mut self, claim: ReplayClaimId) {
        let row = self.sessions.live_mut(self.slot);
        row.retain_callback();
        row.replay_witness = Some(claim);
        if self.was_replay_closing {
            self.sessions.queue_replay_close(self.slot);
        }
    }

    pub(super) fn release_replay(
        &mut self,
        claim: ReplayClaimId,
        replacement: impl FnOnce() -> Option<ReplayClaimId>,
    ) -> Result<(), Error> {
        let row = self.sessions.live_mut(self.slot);
        row.release_callback()?;
        if row.replay_witness == Some(claim) {
            row.replay_witness = replacement();
            if row.replay_witness.is_none() {
                self.sessions
                    .indexes
                    .update_replay_close(&self.sessions.rows, self.slot, false);
            }
        }
        Ok(())
    }
}

impl<'a> Deref for Edit<'_, 'a> {
    type Target = Peer<'a>;

    fn deref(&self) -> &Self::Target {
        &self.sessions.live(self.slot).peer
    }
}

impl DerefMut for Edit<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.sessions.live_mut(self.slot).peer
    }
}

impl Drop for Edit<'_, '_> {
    fn drop(&mut self) {
        let row = self.sessions.live(self.slot);
        let peer = &row.peer;
        let after = peer.core.metrics();
        let reannounce = peer.reannounce;
        let close_replay = row.replay_witness.is_some()
            && !self.was_replay_closing
            && replay_closing(peer.core.phase());
        if self.metrics != after {
            self.sessions.metrics.update_active(&self.metrics, &after);
        }
        match (self.reannounce, reannounce) {
            (false, true) => self.sessions.reannouncing += 1,
            (true, false) => self.sessions.reannouncing -= 1,
            _ => {}
        }
        self.sessions.refresh(self.slot, self.initial);
        if close_replay {
            self.sessions.queue_replay_close(self.slot);
        }
        if matches!(self.mutation, Mutation::External) {
            self.sessions.schedule(self.slot);
        }
    }
}
