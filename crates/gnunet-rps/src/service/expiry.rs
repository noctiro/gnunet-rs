//! Stage peer expiry in admission order and keep admitted effects terminal.

use super::{Action, Peer, PeerTable, Service, Slot, Stage, State, bytes};
use alloc::vec::Vec;
use gnunet_types::Error;

pub(super) struct Expiry {
    slots: Vec<Slot>,
    cutoff: u64,
}

impl Expiry {
    pub(super) fn stage<'i>(
        state: &State<'i>,
        now: u64,
        stage: &mut Stage<'i>,
    ) -> Result<Self, Error> {
        let slots = state
            .peers
            .due(now, stage.max_effects, stage.remaining_bytes()?)?;
        stage.charge_scratch(bytes(&slots)?)?;
        stage.reserve_effects(slots.len())?;
        for &slot in &slots {
            stage.push(Action::ClosePeer {
                group: state.id,
                peer: state.peers.peer(slot),
            })?;
        }
        Ok(Self { slots, cutoff: now })
    }

    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub(super) fn contains(&self, peers: &PeerTable, peer: &Peer) -> bool {
        !self.is_empty() && peers.is_due(peer, self.cutoff)
    }

    pub(super) fn remaining<'a>(
        &'a self,
        peers: &'a PeerTable,
        candidates: &'a [Peer],
    ) -> impl Iterator<Item = Peer> + Clone + 'a {
        candidates
            .iter()
            .copied()
            .filter(|peer| !self.contains(peers, peer))
    }

    pub(super) fn remaining_count(&self, peers: &PeerTable, candidates: &[Peer]) -> usize {
        if self.is_empty() {
            candidates.len()
        } else {
            self.remaining(peers, candidates).count()
        }
    }

    pub(super) fn retire_from(&self, state: &mut State<'_>) {
        if self.is_empty() {
            return;
        }
        let peers = &state.peers;
        state.view.retain(|peer| !self.contains(peers, peer));
        state.pushes.retain(|peer| !self.contains(peers, peer));
        state.pulls.retain(|peer| !self.contains(peers, peer));
        self.retire_peers(&mut state.peers);
        state.peers.release_idle_storage();
    }

    pub(super) fn retire_peers(&self, peers: &mut PeerTable) {
        for &slot in &self.slots {
            peers.remove(slot);
        }
    }
}

impl Service<'_> {
    pub(super) fn expire_only(&mut self, index: usize, now: u64) -> Result<(), Error> {
        let state = &self.groups[index];
        if state.peers.next_deadline().is_none_or(|until| until > now) {
            self.now = now;
            return Ok(());
        }
        let mut stage = self.stage();
        let expired = Expiry::stage(state, now, &mut stage)?;
        let remaining = expired.remaining_count(&state.peers, &state.view);
        if remaining != state.view.len() {
            self.stage_view(state.id, &mut stage, |stage| {
                stage.collect_peers(remaining, expired.remaining(&state.peers, &state.view))
            })?;
        }
        let queue = self.prepare_staged(&stage)?;
        self.discard_expired_effects(index, &expired);
        expired.retire_from(&mut self.groups[index]);
        self.append(stage, queue);
        self.now = now;
        Ok(())
    }

    pub(super) fn discard_expired_effects(&mut self, index: usize, expired: &Expiry) {
        if expired.slots.is_empty() {
            return;
        }
        let state = &self.groups[index];
        // Unsent probes are retired. Admitted originals still get a terminal.
        self.effects.retain_queued(|action| {
            !matches!(action,
                Action::Connect { group, peer } | Action::PeerSend { group, peer, .. }
                if *group == state.id && expired.contains(&state.peers, peer))
        });
    }
}
