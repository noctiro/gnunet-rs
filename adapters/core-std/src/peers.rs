//! CORE neighbors and the work armed by their current session and credit.

use crate::{
    Limits, PeerClass, PeerLoss, PeerLossOrigin, PeerSession, Phase,
    application::{Applications, PeerState, SendAccess},
    control::{ControlBudget, ControlQueue},
};
use gnunet_client::transport as tr;
use gnunet_types::Error;
use gnunet_wire::official::core::PeerId;
use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    ops::{Deref, DerefMut},
};

#[cfg(test)]
mod tests;

pub(super) struct Peer<'a> {
    pub(super) session: PeerSession<'a>,
    pub(super) credits: u32,
    pub(super) controls: ControlQueue,
}

impl<'key> Peer<'key> {
    pub(super) fn new(session: PeerSession<'key>) -> Self {
        Self {
            session,
            credits: tr::SEND_WINDOW,
            controls: ControlQueue::default(),
        }
    }

    fn state(&self, budget: ControlBudget) -> State {
        // The host's deadline can precede the idle timeout exposed by the
        // session API. CORE publishes the next session action to its monitors.
        let timeout = self.session.next_deadline();
        let deadline = if !self.controls.can_generate(budget) {
            self.session.association_expiry()
        } else if self.session.phase() == Phase::Ready {
            Some(0)
        } else {
            (timeout != u64::MAX).then_some(timeout)
        };
        let control_pending = !self.controls.is_empty();
        let monitor = self.session.monitor();
        let access = if !self.session.established() {
            SendAccess::Unconfirmed
        } else if self.credits == 0 || control_pending {
            SendAccess::Blocked
        } else {
            SendAccess::Ready
        };
        State {
            schedule: Readiness {
                deadline,
                control: self.credits > 0 && control_pending,
            },
            application: PeerState {
                class: monitor
                    .class
                    .map_or(PeerClass::UNKNOWN, |c| PeerClass(u32::from(c))),
                state: monitor.state.wire(),
                timeout,
                access,
            },
        }
    }

    pub(super) fn loss(&self, peer: PeerId, origin: PeerLossOrigin, now: u64) -> PeerLoss {
        let (queued_ciphertexts, queued_ciphertext_bytes) = self.controls.counts();
        PeerLoss {
            origin,
            peer,
            phase: self.session.phase(),
            established: self.session.established(),
            next_deadline: self.session.next_deadline(),
            observed_at: now,
            send_credits: self.credits,
            queued_ciphertexts,
            queued_ciphertext_bytes,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Readiness {
    deadline: Option<u64>,
    control: bool,
}

struct State {
    schedule: Readiness,
    application: PeerState,
}

#[derive(Default)]
struct Schedule {
    deadlines: BTreeSet<(u64, PeerId)>,
    controls: BTreeSet<PeerId>,
}

impl Schedule {
    fn update(&mut self, id: PeerId, before: Readiness, after: Readiness) {
        if before.deadline != after.deadline {
            if let Some(target) = before.deadline {
                self.deadlines.remove(&(target, id));
            }
            if let Some(target) = after.deadline {
                self.deadlines.insert((target, id));
            }
        }
        match (before.control, after.control) {
            (false, true) => {
                self.controls.insert(id);
            }
            (true, false) => {
                self.controls.remove(&id);
            }
            _ => {}
        }
    }
}

/// Reconcile timer, control and application readiness after every peer edit.
pub(super) struct Edit<'a, 'key> {
    id: PeerId,
    peer: &'a mut Peer<'key>,
    schedule: &'a mut Schedule,
    applications: &'a mut Applications,
    budget: ControlBudget,
    before: State,
}

impl<'key> Edit<'_, 'key> {
    pub(super) fn can_generate(&self) -> bool {
        self.peer.controls.can_generate(self.budget)
    }

    pub(super) fn parts(&mut self) -> (&mut Peer<'key>, &mut Applications) {
        (self.peer, self.applications)
    }
}

impl<'key> Deref for Edit<'_, 'key> {
    type Target = Peer<'key>;

    fn deref(&self) -> &Self::Target {
        self.peer
    }
}

impl DerefMut for Edit<'_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.peer
    }
}

impl Drop for Edit<'_, '_> {
    fn drop(&mut self) {
        let after = self.peer.state(self.budget);
        self.schedule
            .update(self.id, self.before.schedule, after.schedule);
        if self.before.application != after.application {
            self.applications.set_peer(self.id, after.application);
        }
    }
}

pub(super) enum Pass {
    Due(u64),
    Control,
}

pub(super) struct Peers<'key> {
    entries: BTreeMap<PeerId, Peer<'key>>,
    schedule: Schedule,
    batch: Vec<PeerId>,
    budget: ControlBudget,
    capacity: usize,
}

impl<'key> Peers<'key> {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            entries: BTreeMap::new(),
            schedule: Schedule::default(),
            batch: Vec::new(),
            budget: ControlBudget::new(limits),
            capacity: limits.max_peers,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn has_room(&self) -> bool {
        self.entries.len() < self.capacity
    }

    pub(super) fn contains_key(&self, id: &PeerId) -> bool {
        self.entries.contains_key(id)
    }

    pub(super) fn get(&self, id: &PeerId) -> Option<&Peer<'key>> {
        self.entries.get(id)
    }

    pub(super) fn edit<'a>(
        &'a mut self,
        id: &PeerId,
        applications: &'a mut Applications,
    ) -> Option<Edit<'a, 'key>> {
        let peer = self.entries.get_mut(id)?;
        let before = peer.state(self.budget);
        Some(Edit {
            id: *id,
            peer,
            before,
            schedule: &mut self.schedule,
            applications,
            budget: self.budget,
        })
    }

    pub(super) fn insert(
        &mut self,
        id: PeerId,
        peer: Peer<'key>,
        applications: &mut Applications,
    ) -> Result<(), Error> {
        if !self.has_room() {
            return Err(Error::Capacity);
        }
        let Entry::Vacant(slot) = self.entries.entry(id) else {
            return Err(Error::Conflict);
        };
        let after = peer.state(self.budget);
        slot.insert(peer);
        self.schedule
            .update(id, Readiness::default(), after.schedule);
        applications.set_peer(id, after.application);
        Ok(())
    }

    pub(super) fn remove(
        &mut self,
        id: &PeerId,
        applications: &mut Applications,
    ) -> Option<Peer<'key>> {
        let peer = self.entries.remove(id)?;
        let before = peer.state(self.budget);
        self.schedule
            .update(*id, before.schedule, Readiness::default());
        applications.remove_peer(*id);
        Some(peer)
    }

    pub(super) fn disconnect_all(&mut self, applications: &mut Applications) {
        for &id in self.entries.keys() {
            applications.remove_peer(id);
        }
        self.clear();
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.schedule = Schedule::default();
        self.batch = Vec::new();
    }

    pub(super) fn next_wake(&self) -> Option<u64> {
        self.schedule.deadlines.first().map(|&(target, _)| target)
    }

    /// Snapshot only the peers armed for this pass. The original peer order
    /// and one visit per turn are preserved even when a tick rearms itself.
    pub(super) fn run<E: From<Error>>(
        &mut self,
        pass: Pass,
        applications: &mut Applications,
        mut visit: impl FnMut(PeerId, &mut Peer<'key>, &mut Applications) -> Result<bool, E>,
    ) -> Result<bool, E> {
        self.batch.clear();
        match pass {
            Pass::Due(now) => {
                for &(target, id) in &self.schedule.deadlines {
                    if target > now {
                        break;
                    }
                    self.batch.try_reserve(1).map_err(|_| Error::Capacity)?;
                    self.batch.push(id);
                }
                self.batch.sort_unstable();
            }
            Pass::Control => {
                self.batch
                    .try_reserve(self.schedule.controls.len())
                    .map_err(|_| Error::Capacity)?;
                self.batch.extend(self.schedule.controls.iter().copied());
            }
        }
        let mut work = false;
        for index in 0..self.batch.len() {
            let id = self.batch[index];
            let mut edit = self.edit(&id, applications).ok_or(Error::Stale)?;
            let (peer, applications) = edit.parts();
            work |= visit(id, peer, applications)?;
        }
        Ok(work)
    }
}

#[cfg(test)]
impl<'key> std::ops::Index<&PeerId> for Peers<'key> {
    type Output = Peer<'key>;

    fn index(&self, id: &PeerId) -> &Self::Output {
        &self.entries[id]
    }
}
