//! Schedule discovery deadlines and stage Brahms rounds against the live group.

use super::expiry::Expiry;
use super::peers::Edit;
use super::{
    Action, Error, GroupId, Peer, PeerOutput, PeerState, Random, Rank, Service, Stage, State, add,
    jitter,
};
use crate::sampler::shuffle;
use alloc::vec::Vec;

const GOSSIP_SHARE: usize = 45;
const HISTORY_SHARE: usize = 10;

impl State<'_> {
    fn next_deadline(&self) -> u64 {
        self.peers
            .next_deadline()
            .map_or(self.next_round, |until| until.min(self.next_round))
    }
}

struct Sources<'a, 'i> {
    state: &'a State<'i>,
    expiry: &'a Expiry,
    now: u64,
    pushes: usize,
    pulls: usize,
}

impl<'a, 'i> Sources<'a, 'i> {
    fn new(state: &'a State<'i>, expiry: &'a Expiry, now: u64) -> Self {
        Self {
            state,
            expiry,
            now,
            pushes: expiry.remaining_count(&state.peers, &state.pushes),
            pulls: expiry.remaining_count(&state.peers, &state.pulls),
        }
    }

    fn live(&self, peers: &'a [Peer]) -> impl Iterator<Item = Peer> + 'a {
        self.expiry.remaining(&self.state.peers, peers)
    }

    fn permute(
        &self,
        peers: &'a [Peer],
        count: usize,
        stage: &mut Stage<'i>,
        random: &mut impl Random,
    ) -> Result<Vec<Peer>, Error> {
        let mut permutation = stage.scratch_vec(count)?;
        permutation.extend(self.live(peers));
        shuffle(&mut permutation, random)?;
        Ok(permutation)
    }

    fn rebuilds_view(&self) -> Result<bool, Error> {
        Ok(self.pushes != 0
            && self.pulls != 0
            && product(self.pushes, 100)? <= product(self.state.config.view_size, GOSSIP_SHARE)?)
    }

    fn has_expired(&self, peer: &Peer) -> bool {
        self.expiry.contains(&self.state.peers, peer)
    }
}

impl<'i> Service<'i> {
    /// Earliest original round or live discovery deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        if self.closed {
            return None;
        }
        self.groups.iter().map(State::next_deadline).min()
    }

    /// Process due original timers without assigning a new deadline to old work.
    pub fn round_due(
        &mut self,
        now: u64,
        random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        for index in 0..self.groups.len() {
            let state = &self.groups[index];
            if state.next_deadline() <= now {
                self.round(state.id, now, random, rank)?;
            }
        }
        self.now = now;
        Ok(())
    }

    /// Run one Brahms round, preserving its push/pull/history and flooding bound.
    pub fn round(
        &mut self,
        group: GroupId<'i>,
        now: u64,
        random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        let index = self.group_index(group)?;
        let state = &self.groups[index];
        if state.next_round > now {
            return self.expire_only(index, now);
        }

        let mut stage = self.stage();
        let expired = Expiry::stage(state, now, &mut stage)?;
        let sources = Sources::new(state, &expired, now);
        let replacing = sources.rebuilds_view()?;
        let history = if replacing {
            fraction_ceil(state.config.view_size, HISTORY_SHARE)?
        } else {
            0
        };
        let remaining = expired.remaining_count(&state.peers, &state.view);
        let mut edits = plan_gossip(&sources, remaining, history, &mut stage, random)?;
        let new_view = if replacing {
            Some(self.rebuild_view(&sources, history, &mut edits, &mut stage, random)?)
        } else {
            None
        };

        // Both feeds reach the sampler even when push flooding blocks a view replacement.
        let feed = sources
            .live(&state.pushes)
            .chain(sources.live(&state.pulls));
        let observations =
            state
                .sampler
                .prepare_observations(feed, rank, stage.remaining_bytes()?)?;
        stage.charge_scratch(observations.bytes()?)?;
        let next_round = jitter(now, state.config.round_interval, random)?;
        if let Some(view) = &new_view {
            if *view != state.view {
                self.stage_view(group, &mut stage, |stage| stage.copy_peers(view))?;
            }
        } else if remaining != state.view.len() {
            self.stage_view(group, &mut stage, |stage| {
                stage.collect_peers(remaining, sources.live(&state.view))
            })?;
        }
        let request = state.peers.growth_for(
            edits.iter().filter(|edit| edit.slot.is_none()).count(),
            expired.len(),
        )?;
        let mut spare = stage
            .remaining_bytes()?
            .checked_sub(add(
                request.minimum_bytes(&state.peers)?,
                self.queue_growth_bytes(stage.effects.len(), stage.effects.closings())?,
            )?)
            .ok_or(Error::Capacity)?;
        let growth = request.reserve(&state.peers, self.limits.peers_per_group, &mut spare)?;
        stage.charge_scratch(growth.bytes()?)?;
        let queue = self.prepare_staged(&stage)?;

        self.discard_expired_effects(index, &expired);
        let state = &mut self.groups[index];
        if let Some(view) = new_view {
            if view != state.view {
                state.view = view;
            }
        } else if !expired.is_empty() {
            let peers = &state.peers;
            state.view.retain(|peer| !expired.contains(peers, peer));
        }
        expired.retire_peers(&mut state.peers);
        growth.install(&mut state.peers);
        for edit in edits {
            edit.publish(&mut state.peers);
        }
        state.peers.release_idle_storage();
        observations.publish(&mut state.sampler);
        clear_feed(&mut state.pushes, state.config.view_size);
        clear_feed(&mut state.pulls, state.config.view_size);
        state.next_round = next_round;
        self.append(stage, queue);
        self.now = now;
        Ok(())
    }

    fn rebuild_view(
        &self,
        sources: &Sources<'_, 'i>,
        history: usize,
        edits: &mut Vec<Edit>,
        stage: &mut Stage<'i>,
        random: &mut impl Random,
    ) -> Result<Vec<Peer>, Error> {
        let state = sources.state;
        let limit = state.config.view_size;
        let push_target = fraction_ceil(limit, GOSSIP_SHARE)?.min(sources.pushes);
        let pull_target = (product(limit, GOSSIP_SHARE)? / 100).min(sources.pulls);
        let mut view =
            stage.scratch_vec(limit.min(add(add(push_target, pull_target)?, history)?))?;
        let push = sources.permute(&state.pushes, sources.pushes, stage, random)?;
        let pull = sources.permute(&state.pulls, sources.pulls, stage, random)?;
        for &peer in push
            .iter()
            .take(push_target)
            .chain(pull.iter().take(pull_target))
        {
            self.add_view_peer(state, peer, &mut view, stage)?;
        }
        stage.release_scratch(pull)?;
        stage.release_scratch(push)?;

        let mut available =
            self.limits.peers_per_group - (state.peers.len() - sources.expiry.len());
        for _ in 0..history {
            let Some(peer) = state.sampler.sample(random)? else {
                continue;
            };
            if sources.has_expired(&peer) {
                continue;
            }
            if state.peers.get(&peer).is_some_and(PeerState::is_online) {
                self.add_view_peer(state, peer, &mut view, stage)?;
            } else if peer != self.local
                && !edits.iter().any(|edit| edit.peer == peer)
                && !self.peer_closing(state.id, peer)
            {
                let mut edit = state.peers.edit(peer);
                if edit.slot.is_none() {
                    available = available.checked_sub(1).ok_or(Error::Capacity)?;
                }
                edit.row.request_seed();
                edit.row.start_probe(
                    state.id,
                    peer,
                    sources.now,
                    state.config.probe_timeout,
                    stage,
                )?;
                edits.push(edit);
            }
        }
        Ok(view)
    }

    fn add_view_peer(
        &self,
        state: &State<'i>,
        peer: Peer,
        view: &mut Vec<Peer>,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        if view.len() < state.config.view_size && !view.contains(&peer) {
            debug_assert!(view.len() < view.capacity());
            view.push(peer);
            self.notify_stream(state.id, peer, stage)?;
        }
        Ok(())
    }
}

fn plan_gossip<'i>(
    sources: &Sources<'_, 'i>,
    view_count: usize,
    history: usize,
    stage: &mut Stage<'i>,
    random: &mut impl Random,
) -> Result<Vec<Edit>, Error> {
    let state = sources.state;
    let permutation = sources.permute(&state.view, view_count, stage, random)?;
    let count = fraction_ceil(permutation.len(), GOSSIP_SHARE)?;
    let pull_start = count.min(permutation.len().saturating_sub(count));
    let pull = permutation
        .iter()
        .skip(pull_start)
        .take(count)
        .map(|&peer| state.peers.edit(peer))
        .filter(|edit| edit.slot.is_some() && edit.row.can_pull());
    let pulls = pull.clone().count();
    let mut edits = stage.scratch_vec(add(pulls, history)?)?;
    stage.reserve_effects(add(count, pulls)?)?;
    for &peer in permutation.iter().take(count) {
        stage.push(Action::PeerSend {
            group: state.id,
            peer,
            message: PeerOutput::Push,
        })?;
    }
    for mut edit in pull {
        let serial = stage.push(Action::PeerSend {
            group: state.id,
            peer: edit.peer,
            message: PeerOutput::PullRequest,
        })?;
        let until = PeerState::deadline_after(sources.now, state.config.probe_timeout)?;
        edit.row.queue_pull(serial, until);
        edits.push(edit);
    }
    stage.release_scratch(permutation)?;
    Ok(edits)
}

fn clear_feed(values: &mut Vec<Peer>, view_size: usize) {
    // Keep normal round capacity; release outlier allocations after a burst.
    if values.capacity() > view_size.next_power_of_two() {
        *values = Vec::new();
    } else {
        values.clear();
    }
}

fn product(value: usize, percent: usize) -> Result<usize, Error> {
    value.checked_mul(percent).ok_or(Error::Overflow)
}

fn fraction_ceil(value: usize, percent: usize) -> Result<usize, Error> {
    Ok(product(value, percent)?.div_ceil(100))
}
