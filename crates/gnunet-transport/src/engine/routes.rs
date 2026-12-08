//! Original communicator queues and their ordered peer index.

use super::{ClientId, PathState, PeerId, Queue, RETRY, Times, UNCONFIRMED, monitor, slots};
use alloc::vec::Vec;
use core::{
    num::NonZeroU64,
    ops::{Index, IndexMut},
    slice::Iter,
};
use gnunet_types::Error;

// A short scan costs less than following an index and needs no extra allocation.
const LINEAR_LIMIT: usize = 8;

pub(super) struct Route {
    pub(super) owner: ClientId,
    pub(super) description: Queue,
    pub(super) address: Vec<u8>,
    pub(super) serial: u64,
    pub(super) nonce: [u8; 32],
    pub(super) challenge_pending: bool,
    pub(super) challenge_first: u64,
    pub(super) challenge_last: u64,
    pub(super) challenge_next: u64,
    // Monotonic rate floor minted only by actual local Challenge job admission.
    pub(super) challenge_not_before: u64,
    valid_until: u64,
    pub(super) monitor_last_validation: u64,
    pub(super) monitor_valid_until: u64,
    pub(super) monitor_next_validation: u64,
    pub(super) monitor_rtt: Option<u64>,
    pub(super) inflight: u64,
    pub(super) available: u64,
    pub(super) unlimited: bool,
}

impl Route {
    pub(super) fn new(
        owner: ClientId,
        description: Queue,
        address: Vec<u8>,
        serial: u64,
        nonce: [u8; 32],
        times: Times,
        valid_until: u64,
    ) -> Self {
        let now = times.monotonic().0;
        Self {
            owner,
            description,
            address,
            serial,
            nonce,
            challenge_pending: true,
            challenge_first: now,
            challenge_last: now,
            challenge_next: now.saturating_add(RETRY),
            challenge_not_before: 0,
            valid_until,
            monitor_last_validation: 0,
            monitor_valid_until: 0,
            monitor_next_validation: monitor::next_absolute(times, RETRY),
            monitor_rtt: None,
            inflight: 0,
            available: description.length,
            unlimited: description.length == u64::MAX,
        }
    }

    pub(super) const fn valid_until(&self) -> u64 {
        self.valid_until
    }

    pub(super) const fn unconfirmed_expired(&self, now: u64) -> bool {
        self.valid_until == 0 && now.saturating_sub(self.challenge_first) > UNCONFIRMED
    }

    pub(super) fn schedule_challenge(&mut self, times: Times, desired: u64) {
        self.challenge_next = desired.max(self.challenge_not_before);
        self.monitor_next_validation = monitor::next_absolute(
            times,
            self.challenge_next.saturating_sub(times.monotonic().0),
        );
    }

    /// A fresh hint or newly usable queue can recover a dormant validation.
    pub(super) fn request_validation(&mut self, times: Times) {
        let now = times.monotonic().0;
        if self.valid_until > now {
            return;
        }
        if self.unconfirmed_expired(now) {
            self.challenge_pending = false;
            self.challenge_first = now;
            self.challenge_last = now;
        }
        self.schedule_challenge(times, self.challenge_next.min(now));
    }
}

pub(super) struct Routes {
    // A serial is assigned once, and physical retirement preserves order.
    rows: Vec<Route>,
    // An empty index means linear mode. Once built, positions are ordered by
    // peer and then by admission order, until the last queue is retired.
    by_peer: Vec<usize>,
    // Changes that can alter an eligible queue view or its expiry bound.
    validity_revision: Option<NonZeroU64>,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            by_peer: Vec::new(),
            validity_revision: Some(NonZeroU64::MIN),
        }
    }
}

impl Routes {
    pub(super) const fn validity_revision(&self) -> Option<NonZeroU64> {
        self.validity_revision
    }

    fn validity_changed(&mut self) {
        self.validity_revision = self
            .validity_revision
            .and_then(|revision| revision.checked_add(1));
    }

    pub(super) fn set_valid_until(&mut self, index: usize, until: u64) {
        if self.rows[index].valid_until != until {
            self.rows[index].valid_until = until;
            self.validity_changed();
        }
    }

    pub(super) fn expire_peer(&mut self, peer: PeerId, times: Times) {
        let now = times.monotonic().0;
        let mut changed = false;
        self.for_each_peer_mut(peer, |route| {
            changed |= route.valid_until != 0;
            route.valid_until = 0;
            if !route.challenge_pending {
                route.challenge_first = now;
                route.challenge_last = now;
                route.schedule_challenge(times, now);
            }
        });
        if changed {
            self.validity_changed();
        }
    }

    pub(super) fn reserve(&mut self, limit: usize) -> Result<(), Error> {
        slots::reserve_vec(&mut self.rows, limit)?;
        if !self.by_peer.is_empty() {
            slots::reserve_vec(&mut self.by_peer, limit)?;
        } else if self.rows.len() == LINEAR_LIMIT {
            self.by_peer
                .try_reserve_exact(self.rows.len() + 1)
                .map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    pub(super) fn push(&mut self, route: Route) {
        debug_assert!(
            self.rows
                .last()
                .is_none_or(|last| last.serial < route.serial)
        );
        debug_assert!(self.rows.len() < self.rows.capacity());
        if self.by_peer.is_empty() && self.rows.len() == LINEAR_LIMIT {
            self.rebuild_index();
        }
        if !self.by_peer.is_empty() {
            debug_assert!(self.by_peer.len() < self.by_peer.capacity());
            let peer = route.description.peer;
            let rank = self
                .by_peer
                .partition_point(|&index| self.rows[index].description.peer <= peer);
            self.by_peer.insert(rank, self.rows.len());
        }
        if route.valid_until != 0 {
            self.validity_changed();
        }
        self.rows.push(route);
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn iter(&self) -> Iter<'_, Route> {
        self.rows.iter()
    }

    pub(super) fn position(&self, serial: u64) -> Option<usize> {
        if self.by_peer.is_empty() {
            self.rows.iter().position(|row| row.serial == serial)
        } else {
            self.rows
                .binary_search_by_key(&serial, |row| row.serial)
                .ok()
        }
    }

    pub(super) fn by_serial(&self, serial: u64) -> Option<&Route> {
        self.position(serial).map(|index| &self.rows[index])
    }

    pub(super) fn by_serial_mut(&mut self, serial: u64) -> Option<&mut Route> {
        self.position(serial).map(|index| &mut self.rows[index])
    }

    fn peer_start(&self, peer: PeerId) -> usize {
        self.by_peer
            .partition_point(|&index| self.rows[index].description.peer < peer)
    }

    pub(super) fn peer_indices(&self, peer: PeerId) -> impl Iterator<Item = usize> + '_ {
        let scan = if self.by_peer.is_empty() {
            self.rows.len()
        } else {
            0
        };
        let linear = (0..scan).filter(move |&index| self.rows[index].description.peer == peer);
        linear.chain(self.indexed_peer(peer))
    }

    fn indexed_peer(&self, peer: PeerId) -> impl Iterator<Item = usize> + '_ {
        self.by_peer[self.peer_start(peer)..]
            .iter()
            .copied()
            .take_while(move |&index| self.rows[index].description.peer == peer)
    }

    pub(super) fn for_peer(&self, peer: PeerId) -> impl Iterator<Item = &Route> + '_ {
        self.peer_indices(peer).map(|index| &self.rows[index])
    }

    pub(super) fn direct_paths(&self, peer: PeerId, now: u64) -> PathState {
        if self.by_peer.is_empty() {
            PathState::direct(
                self.rows.iter().filter(|row| row.description.peer == peer),
                now,
            )
        } else {
            PathState::direct(self.indexed_peer(peer).map(|index| &self.rows[index]), now)
        }
    }

    pub(super) fn direct_paths_except(
        &self,
        peer: PeerId,
        now: u64,
        excluded_queue: Option<(&ClientId, u32)>,
    ) -> PathState {
        let Some((owner, queue)) = excluded_queue else {
            return self.direct_paths(peer, now);
        };
        PathState::direct(
            self.for_peer(peer)
                .filter(|route| !(route.owner == *owner && route.description.id == queue)),
            now,
        )
    }

    fn for_each_peer_mut(&mut self, peer: PeerId, mut visit: impl FnMut(&mut Route)) {
        if self.by_peer.is_empty() {
            self.rows
                .iter_mut()
                .filter(|row| row.description.peer == peer)
                .for_each(visit);
            return;
        }
        let start = self.peer_start(peer);
        for &index in &self.by_peer[start..] {
            let row = &mut self.rows[index];
            if row.description.peer != peer {
                break;
            }
            visit(row);
        }
    }

    pub(super) fn queue_index(&self, owner: &ClientId, peer: PeerId, queue: u32) -> Option<usize> {
        self.peer_indices(peer).find(|&index| {
            let row = &self.rows[index];
            row.owner == *owner && row.description.id == queue
        })
    }

    pub(super) fn remove_queue(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        queue: u32,
    ) -> Option<u64> {
        let removed = self.queue_index(owner, peer, queue)?;
        let route = self.rows.remove(removed);
        if route.valid_until != 0 {
            self.validity_changed();
        }
        if !self.release_empty_storage() {
            self.by_peer.retain_mut(|index| {
                if *index == removed {
                    return false;
                }
                *index -= usize::from(*index > removed);
                true
            });
        }
        Some(route.serial)
    }

    pub(super) fn remove_owner(&mut self, owner: &ClientId) {
        let count = self.rows.len();
        let mut changed = false;
        self.rows.retain(|row| {
            if row.owner != *owner {
                return true;
            }
            changed |= row.valid_until != 0;
            false
        });
        if self.rows.len() == count {
            return;
        }
        if changed {
            self.validity_changed();
        }
        if self.release_empty_storage() {
            return;
        }
        if !self.by_peer.is_empty() {
            self.rebuild_index();
        }
    }

    fn release_empty_storage(&mut self) -> bool {
        if !self.rows.is_empty() {
            return false;
        }
        self.rows = Vec::new();
        self.by_peer = Vec::new();
        true
    }

    fn rebuild_index(&mut self) {
        // Reuse the reservation and preserve each peer's original precedence.
        debug_assert!(self.rows.len() <= self.by_peer.capacity());
        self.by_peer.clear();
        self.by_peer.extend(0..self.rows.len());
        self.by_peer.sort_unstable_by(|a, b| {
            self.rows[*a]
                .description
                .peer
                .cmp(&self.rows[*b].description.peer)
                .then(a.cmp(b))
        });
    }
}

impl Index<usize> for Routes {
    type Output = Route;

    fn index(&self, index: usize) -> &Route {
        &self.rows[index]
    }
}

impl IndexMut<usize> for Routes {
    fn index_mut(&mut self, index: usize) -> &mut Route {
        &mut self.rows[index]
    }
}
