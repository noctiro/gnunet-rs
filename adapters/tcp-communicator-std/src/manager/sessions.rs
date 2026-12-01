//! Stable peer slots with indexes for readiness, deadlines and retirement.
use super::{
    HandshakeBounds, HostError, Key, Peer, check_limit, drive::PeerTask, history::replay_closing,
    reserve_row,
};
use crate::peer::input::Scratch;
use gnunet_crypto::EddsaPublicKey;
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_tcp_communicator_core::{metrics::Metrics, session::Phase};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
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
    pub(super) wake: Waker,
    pub(super) task: PeerTask,
}

#[derive(Default)]
struct Slot<'a> {
    row: Option<Row<'a>>,
    next_free: Option<NonZeroU32>,
    native: Cell,
    proto: Cell,
    logical: Cell,
    logical_at: Option<u64>,
    retirement: Cell,
    callbacks: usize,
    replay_callbacks: u32,
    replay_close: Cell,
    deferred: Option<NonZeroU32>,
}

impl Slot<'_> {
    fn native_target(&self) -> Option<(Instant, Key)> {
        let row = self.row.as_ref()?;
        Some((row.peer.initial?.hard(), row.key))
    }

    fn proto_target(&self) -> Option<(u64, Key)> {
        let row = self.row.as_ref()?;
        Some((row.peer.initial?.until(), row.key))
    }

    fn logical_target(&self) -> Option<(u64, Key)> {
        Some((self.logical_at?, self.row.as_ref()?.key))
    }

    fn retirement_key(&self) -> Option<Key> {
        let row = self.row.as_ref()?;
        (self.callbacks == 0 && row.peer.core.phase() == Phase::Closed).then_some(row.key)
    }
}

pub(super) struct Sessions<'a> {
    limit: usize,
    slots: Vec<Slot<'a>>,
    // Admission order supports binary lookup by session key or TRANSPORT queue.
    // Readiness and deadline indexes name stable slots directly.
    order: VecDeque<u32>,
    first_free: Option<NonZeroU32>,
    ready: ReadySlots,
    deferred: Vec<u32>,
    native: Heap,
    proto: Heap,
    logical: Heap,
    retirement: Heap,
    replay_close: Heap,
    native_alarm: Option<Pin<Box<Sleep>>>,
    metrics: Metrics,
    reannouncing: usize,
}

impl<'a> Sessions<'a> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        check_limit::<Slot<'a>>(limit)?;
        check_limit::<u32>(limit)?;
        Ok(Self::empty(limit, ReadySlots::new(limit)?))
    }

    fn empty(limit: usize, ready: ReadySlots) -> Self {
        Self {
            limit,
            slots: Vec::new(),
            order: VecDeque::new(),
            first_free: None,
            ready,
            deferred: Vec::new(),
            native: Heap::default(),
            proto: Heap::default(),
            logical: Heap::default(),
            retirement: Heap::default(),
            replay_close: Heap::default(),
            native_alarm: None,
            metrics: Metrics::default(),
            reannouncing: 0,
        }
    }

    pub(super) fn into_empty<'next>(self) -> Sessions<'next> {
        debug_assert!(self.is_empty());
        Sessions {
            metrics: self.metrics,
            ..Sessions::empty(self.limit, self.ready)
        }
    }

    pub(super) fn limit(&self) -> usize {
        self.limit
    }

    pub(super) fn len(&self) -> usize {
        self.order.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub(super) fn metrics(&self) -> Metrics {
        self.metrics
    }

    pub(super) fn reannounced(&self) -> bool {
        self.reannouncing == 0
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        reserve_row(&mut self.order, self.limit)?;
        let live = self.order.len() + 1;
        if self.deferred.capacity() < live {
            let capacity = self
                .deferred
                .capacity()
                .saturating_mul(2)
                .max(live)
                .min(self.limit);
            self.deferred
                .try_reserve_exact(capacity - self.deferred.len())
                .map_err(|_| Error::Capacity)?;
        }
        let len = self.slots.len();
        if self.first_free.is_none() && len == self.slots.capacity() {
            self.slots
                .try_reserve_exact(len.max(1).min(self.limit - len))
                .map_err(|_| Error::Capacity)?;
        }
        let slot = self.first_free.map_or(len, |free| free.get() as usize - 1);
        self.ready.reserve(slot)
    }

    #[expect(
        clippy::expect_used,
        reason = "the original vacant slot was reserved before admission"
    )]
    pub(super) fn insert(&mut self, key: Key, peer: Peer<'a>) {
        debug_assert!(self.order.len() < self.order.capacity());
        debug_assert!(self.order.back().is_none_or(|&slot| {
            let row = self.live(slot as usize);
            row.key < key && row.peer.qid < peer.qid
        }));
        let slot = if let Some(free) = self.first_free {
            let slot = free.get() as usize - 1;
            self.first_free = self.slots[slot].next_free.take();
            slot
        } else {
            let slot = self.slots.len();
            debug_assert!(slot < self.slots.capacity());
            self.slots.push(Slot::default());
            slot
        };
        self.metrics.add_active(peer.core.metrics());
        self.reannouncing += usize::from(peer.reannounce);
        let wake = self
            .ready
            .install(slot)
            .expect("reserved peer readiness slot");
        self.slots[slot].row = Some(Row {
            key,
            peer,
            wake,
            task: PeerTask::Connect,
        });
        self.refresh(slot, None);
        self.order.push_back(slot as u32);
    }

    pub(super) fn position(&self, key: Key) -> Result<usize, Error> {
        self.order
            .binary_search_by_key(&key, |&slot| self.live(slot as usize).key)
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
            .binary_search_by_key(&qid, |&slot| self.live(slot as usize).peer.qid)
            .ok()
    }

    pub(super) fn row(&self, position: usize) -> &Row<'a> {
        self.live(self.order[position] as usize)
    }

    pub(super) fn edit(&mut self, position: usize) -> Edit<'_, 'a> {
        self.edit_slot(self.order[position] as usize, Mutation::External)
    }

    pub(super) fn ready_row(&self, slot: usize) -> &Row<'a> {
        self.live(slot)
    }

    pub(super) fn drive_slot(&mut self, slot: usize) -> Edit<'_, 'a> {
        self.edit_slot(slot, Mutation::Polling)
    }

    pub(super) fn begin_turn(&mut self, now: u64, owner: &Waker) {
        // A deferred effect waits on shared capacity or replay progress. The
        // next owner poll retries it, but it does not wake the owner on its own.
        for index in self.deferred.drain(..) {
            let slot = index as usize;
            self.slots[slot].deferred = None;
            self.ready.schedule(slot);
        }
        if let Some(slot) = self.logical.first(&self.slots, |s| &s.logical)
            && self.slots[slot].logical_at.is_some_and(|at| now >= at)
        {
            self.ready.schedule(slot);
        }
        self.ready.begin(owner);
    }

    pub(super) fn pop_ready(&self) -> Option<usize> {
        self.ready.pop()
    }

    pub(super) fn ready_again(&self) -> bool {
        self.ready.is_pending()
    }

    pub(super) fn continue_with(&mut self, slot: usize, task: PeerTask) {
        self.live_mut(slot).task = task;
        self.schedule(slot);
    }

    pub(super) fn trim_idle_storage(&mut self, slot: usize, scratch: &mut Scratch) {
        self.live_mut(slot).peer.trim_idle_storage(scratch);
    }

    pub(super) fn schedule(&self, slot: usize) {
        if !matches!(
            self.live(slot).peer.core.phase(),
            Phase::Detached | Phase::Closed
        ) {
            self.ready.schedule(slot);
        }
    }

    pub(super) fn defer(&mut self, slot: usize) {
        debug_assert!(self.slots[slot].deferred.is_none());
        debug_assert!(self.deferred.len() < self.deferred.capacity());
        self.deferred.push(slot as u32);
        self.slots[slot].deferred = NonZeroU32::new(self.deferred.len() as u32);
    }

    fn remove_deferred(&mut self, slot: usize) {
        if let Some(position) = self.slots[slot].deferred.take() {
            let index = position.get() as usize - 1;
            self.deferred.swap_remove(index);
            if let Some(&moved) = self.deferred.get(index) {
                self.slots[moved as usize].deferred = Some(position);
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Row<'a>> {
        self.order.iter().map(|&slot| self.live(slot as usize))
    }

    pub(super) fn after(&self, mark: Key) -> impl Iterator<Item = &Row<'a>> {
        let first = self
            .order
            .partition_point(|&slot| self.live(slot as usize).key <= mark);
        self.order
            .range(first..)
            .map(|&slot| self.live(slot as usize))
    }

    pub(super) fn next_retirement(&self) -> Option<Key> {
        let slot = self.retirement.first(&self.slots, |s| &s.retirement)?;
        Some(self.live(slot).key)
    }

    #[expect(
        clippy::expect_used,
        reason = "an admitted replay claim has a verified peer"
    )]
    pub(super) fn take_replay_close(&mut self) -> Option<(Key, EddsaPublicKey)> {
        let slot = self.replay_close.first(&self.slots, |s| &s.replay_close)?;
        let row = self.live(slot);
        let peer = row.peer.core.target().expect("original replay peer");
        let original = (row.key, peer);
        self.update_replay_close(slot, None);
        Some(original)
    }

    fn mark_replay_close(&mut self, slot: usize) {
        if !self.slots[slot].replay_close.is_indexed() {
            self.update_replay_close(slot, Some(self.live(slot).key));
        }
    }

    fn update_replay_close(&mut self, slot: usize, pending: Option<Key>) {
        self.replay_close.update(
            &mut self.slots,
            slot,
            |s| &mut s.replay_close,
            |s, actual| {
                if actual == slot {
                    pending
                } else {
                    s.row.as_ref().map(|row| row.key)
                }
            },
        );
    }

    pub(super) fn ready_to_retire(&self, position: usize) -> bool {
        self.slots[self.order[position] as usize]
            .retirement
            .is_indexed()
    }

    pub(super) fn remove(&mut self, position: usize) -> Option<Peer<'a>> {
        let slot = self.order.remove(position)? as usize;
        debug_assert!(self.slots[slot].retirement.is_indexed());
        self.ready.remove(slot);
        self.remove_deferred(slot);
        debug_assert_eq!(self.slots[slot].replay_callbacks, 0);
        debug_assert!(!self.slots[slot].replay_close.is_indexed());
        let removed = self.slots[slot].row.take()?;
        self.reannouncing -= usize::from(removed.peer.reannounce);
        // Closed sessions already withdrew their queues. Their lifetime counts stay.
        self.refresh(slot, removed.peer.initial);
        self.slots[slot].next_free = self.first_free;
        self.first_free = NonZeroU32::new(slot as u32 + 1);
        if self.order.is_empty() {
            self.order = VecDeque::new();
            self.slots = Vec::new();
            self.first_free = None;
            self.deferred = Vec::new();
        }
        Some(removed.peer)
    }

    #[expect(
        clippy::expect_used,
        reason = "only live order and heaps name occupied slots"
    )]
    fn live(&self, slot: usize) -> &Row<'a> {
        self.slots[slot].row.as_ref().expect("occupied TCP slot")
    }

    #[expect(clippy::expect_used, reason = "edit only borrows an occupied slot")]
    fn live_mut(&mut self, slot: usize) -> &mut Row<'a> {
        self.slots[slot].row.as_mut().expect("occupied TCP slot")
    }

    fn edit_slot(&mut self, slot: usize, mutation: Mutation) -> Edit<'_, 'a> {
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

    fn refresh(&mut self, slot: usize, was_initial: Option<HandshakeBounds>) {
        let (initial, logical, closed) =
            self.slots[slot]
                .row
                .as_mut()
                .map_or((None, None, false), |row| {
                    let peer = &mut row.peer;
                    if peer.core.phase() == Phase::Closed {
                        peer.initial = None;
                        (None, None, true)
                    } else {
                        (
                            peer.initial,
                            peer.core.deadline().filter(|&at| at != u64::MAX),
                            false,
                        )
                    }
                });
        if was_initial != initial {
            self.native.update(
                &mut self.slots,
                slot,
                |s| &mut s.native,
                |s, _| s.native_target(),
            );
            self.proto.update(
                &mut self.slots,
                slot,
                |s| &mut s.proto,
                |s, _| s.proto_target(),
            );
        }
        if self.slots[slot].logical_at != logical {
            self.slots[slot].logical_at = logical;
            self.logical.update(
                &mut self.slots,
                slot,
                |s| &mut s.logical,
                |s, _| s.logical_target(),
            );
        }
        let original = &self.slots[slot];
        if original.retirement.is_indexed() != (closed && original.callbacks == 0) {
            self.retirement.update(
                &mut self.slots,
                slot,
                |s| &mut s.retirement,
                |s, _| s.retirement_key(),
            );
        }
    }

    pub(super) fn logical_target(&self) -> Option<u64> {
        let slot = self.logical.first(&self.slots, |s| &s.logical)?;
        self.slots[slot].logical_at
    }

    fn next_native(&self) -> Option<(usize, Instant)> {
        let slot = self.native.first(&self.slots, |s| &s.native)?;
        Some((slot, self.slots[slot].native_target()?.0))
    }

    fn expire(&mut self, slot: usize) -> (Key, HostError) {
        let key = self.live(slot).key;
        (key, self.edit_slot(slot, Mutation::External).expire_proto())
    }

    pub(super) fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<(Key, HostError)> {
        let Some((slot, at)) = self.next_native() else {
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
        if let Some((slot, at)) = self.next_native()
            && Instant::now() >= at
        {
            return Some(self.expire(slot));
        }
        let slot = self.proto.first(&self.slots, |s| &s.proto)?;
        let (at, _) = self.slots[slot].proto_target()?;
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
    slot: usize,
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
        // Each hold has a distinct row in one of two layout-bounded collections.
        self.sessions.slots[self.slot].callbacks += 1;
    }

    pub(super) fn release_callback(&mut self) -> Result<(), Error> {
        let pending = &mut self.sessions.slots[self.slot].callbacks;
        *pending = pending.checked_sub(1).ok_or(Error::Conflict)?;
        Ok(())
    }

    pub(super) fn retain_replay(&mut self) {
        self.retain_callback();
        // Every claim has a distinct nonzero PEERSTORE request ID.
        self.sessions.slots[self.slot].replay_callbacks += 1;
        if self.was_replay_closing {
            self.sessions.mark_replay_close(self.slot);
        }
    }

    pub(super) fn release_replay(&mut self) -> Result<(), Error> {
        let remaining = self.sessions.slots[self.slot]
            .replay_callbacks
            .checked_sub(1)
            .ok_or(Error::Conflict)?;
        self.release_callback()?;
        self.sessions.slots[self.slot].replay_callbacks = remaining;
        if remaining == 0 && self.sessions.slots[self.slot].replay_close.is_indexed() {
            self.sessions.update_replay_close(self.slot, None);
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
        let peer = &self.sessions.live(self.slot).peer;
        let after = peer.core.metrics();
        let reannounce = peer.reannounce;
        let close_replay = !self.was_replay_closing
            && self.sessions.slots[self.slot].replay_callbacks != 0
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
            self.sessions.mark_replay_close(self.slot);
        }
        if matches!(self.mutation, Mutation::External) {
            self.sessions.schedule(self.slot);
        }
    }
}
