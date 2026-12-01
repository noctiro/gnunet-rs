//! Plan one authenticated peer input against the live group, then publish it.

mod hints;
mod storage;

use super::peers::Edit as RowEdit;
use super::*;
use hints::Hint;
use storage::{Additions, Growth};

#[derive(Default)]
enum Subject {
    #[default]
    None,
    Write(RowEdit),
    Retire {
        peer: Peer,
        slot: Option<Slot>,
    },
}

#[derive(Clone, Copy, Default)]
enum ViewEdit {
    #[default]
    Keep,
    Add(Peer),
    Remove(Peer),
}

impl ViewEdit {
    fn snapshot(self, view: &[Peer], stage: &Stage<'_>) -> Result<Vec<Peer>, Error> {
        match self {
            Self::Keep => stage.copy_peers(view),
            Self::Add(peer) => {
                stage.collect_peers(view.len() + 1, view.iter().copied().chain([peer]))
            }
            Self::Remove(peer) => stage.collect_peers(
                view.len() - 1,
                view.iter().copied().filter(|entry| *entry != peer),
            ),
        }
    }
}

#[derive(Default)]
struct Turn {
    subject: Subject,
    view: ViewEdit,
    push: Option<Peer>,
    pull: Option<Peer>,
    observation: Option<Peer>,
    hints: Vec<Hint>,
    hinted_peers: usize,
    hinted_pulls: usize,
}

impl Turn {
    fn additions(&self) -> Additions {
        Additions {
            peers: self.hinted_peers
                + usize::from(matches!(&self.subject, Subject::Write(edit) if edit.slot.is_none())),
            view: usize::from(matches!(self.view, ViewEdit::Add(_))),
            pushes: usize::from(self.push.is_some()),
            pulls: self.hinted_pulls + usize::from(self.pull.is_some()),
        }
    }

    fn effective_peer(&self, state: &State<'_>, peer: Peer) -> RowEdit {
        match self.subject {
            Subject::Write(edit) if edit.peer == peer => edit,
            _ => state.peers.edit(peer),
        }
    }

    fn retired_peer(&self) -> Option<Peer> {
        match self.subject {
            Subject::Retire { peer, .. } => Some(peer),
            _ => None,
        }
    }

    fn publish(self, state: &mut State<'_>) {
        if let Subject::Write(edit) = self.subject {
            edit.publish(&mut state.peers);
        }
        state.pushes.extend(self.push);
        state.pulls.extend(self.pull);
        for hint in self.hints {
            match hint {
                Hint::Write(edit) => edit.publish(&mut state.peers),
                Hint::Pull(peer) => state.pulls.push(peer),
            }
        }
        if let Subject::Retire { peer, slot } = self.subject {
            if let Some(slot) = slot {
                state.peers.remove(slot);
                state.peers.release_idle_storage();
            }
            state.pushes.retain(|entry| *entry != peer);
            state.pulls.retain(|entry| *entry != peer);
        }
        match self.view {
            ViewEdit::Keep => {}
            ViewEdit::Add(peer) => state.view.push(peer),
            ViewEdit::Remove(peer) => state.view.retain(|entry| *entry != peer),
        }
    }
}

struct Prepared<'i> {
    turn: Turn,
    stage: Stage<'i>,
    growth: Growth,
    queue: EffectGrowth<'i>,
}

impl<'i> Service<'i> {
    fn peer_turn_index(&self, group: GroupId<'i>, peer: Peer) -> Result<usize, Error> {
        let index = self.group_index(group)?;
        if self.peer_closing(group, peer) {
            return Err(Error::WouldBlock);
        }
        Ok(index)
    }

    fn plan_qualification(
        &self,
        state: &State<'i>,
        mut edit: RowEdit,
        turn: &mut Turn,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        self.check_peer_capacity(state, &edit)?;
        let peer = edit.peer;
        edit.row.qualify();
        if core::mem::take(&mut edit.row.pull_discovered) && !state.pulls.contains(&peer) {
            if state.pulls.len() >= self.limits.peers_per_group {
                return Err(Error::Capacity);
            }
            turn.pull = Some(peer);
        }
        if edit.row.seed == Seed::Waiting {
            edit.row.seed = Seed::Observed;
            turn.observation = Some(peer);
            if state.view.len() < state.config.view_size && !state.view.contains(&peer) {
                turn.view = ViewEdit::Add(peer);
                self.notify_stream(state.id, peer, stage)?;
                self.stage_view(state.id, stage, |stage| {
                    turn.view.snapshot(&state.view, stage)
                })?;
            }
        }
        turn.subject = Subject::Write(edit);
        Ok(())
    }

    fn check_peer_capacity(&self, state: &State<'_>, edit: &RowEdit) -> Result<(), Error> {
        if edit.slot.is_none() && state.peers.len() >= self.limits.peers_per_group {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn prepare_input(
        &self,
        state: &State<'i>,
        turn: Turn,
        stage: Stage<'i>,
    ) -> Result<Prepared<'i>, Error> {
        let added = turn.additions();
        let scratch = bytes(&turn.hints)?;
        let minimum = add(
            add(stage.bytes()?, scratch)?,
            add(
                added.minimum_bytes(state)?,
                self.queue_growth_bytes(stage.effects.len(), stage.effects.closings())?,
            )?,
        )?;
        let spare = stage.budget.checked_sub(minimum).ok_or(Error::Capacity)?;
        let growth = added.reserve(state, self.limits, spare)?;
        let queue = self.prepare(&stage, add(scratch, growth.bytes()?)?)?;
        Ok(Prepared {
            turn,
            stage,
            growth,
            queue,
        })
    }

    fn publish_input(&mut self, index: usize, prepared: Prepared<'i>) {
        let Prepared {
            turn,
            stage,
            growth,
            queue,
        } = prepared;
        let state = &mut self.groups[index];
        if let Some(peer) = turn.retired_peer() {
            let group = state.id;
            // Admitted originals still need the host's terminal disposition.
            self.effects.retain_queued(|action| {
                !matches!(*action,
                    Action::Connect { group: g, peer: p } | Action::PeerSend { group: g, peer: p, .. }
                    if (g, p) == (group, peer))
            });
        }
        growth.install(state);
        turn.publish(state);
        self.append(stage, queue);
    }

    fn accept_input(
        &mut self,
        index: usize,
        turn: Turn,
        stage: Stage<'i>,
        now: u64,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        let prepared = self.prepare_input(&self.groups[index], turn, stage)?;
        // The sampler uses its existing scratch and commits atomically. All
        // remaining publication is infallible, including any table growth.
        if let Some(peer) = prepared.turn.observation {
            self.groups[index].sampler.observe(peer, rank)?;
        }
        self.publish_input(index, prepared);
        self.now = now;
        Ok(())
    }

    /// Seed one real public candidate, with bounded real PULL probing.
    pub fn discover(
        &mut self,
        group: GroupId<'i>,
        peer: Peer,
        now: u64,
        _random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        let index = self.peer_turn_index(group, peer)?;
        let state = &self.groups[index];
        let mut edit = state.peers.edit(peer);
        if peer == self.local || edit.row.seed == Seed::Observed {
            self.now = now;
            return Ok(());
        }
        self.check_peer_capacity(state, &edit)?;
        let mut stage = self.stage();
        let mut turn = Turn::default();
        edit.row.request_seed();
        if edit.row.is_online() {
            self.plan_qualification(state, edit, &mut turn, &mut stage)?;
        } else {
            edit.row
                .start_probe(group, peer, now, state.config.probe_timeout, &mut stage)?;
            turn.subject = Subject::Write(edit);
        }
        self.accept_input(index, turn, stage, now, rank)
    }

    /// Grant online qualification only after actual authenticated remote evidence.
    pub fn peer_connected(
        &mut self,
        group: GroupId<'i>,
        peer: Peer,
        now: u64,
        _random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        let index = self.peer_turn_index(group, peer)?;
        if peer == self.local {
            self.now = now;
            return Ok(());
        }
        let state = &self.groups[index];
        let edit = state.peers.edit(peer);
        if !edit.row.needs_qualification() {
            self.now = now;
            return Ok(());
        }
        let mut turn = Turn::default();
        let mut stage = self.stage();
        self.plan_qualification(state, edit, &mut turn, &mut stage)?;
        self.accept_input(index, turn, stage, now, rank)
    }

    /// Handle an already framed authenticated same-group peer message.
    ///
    /// Return success before the host releases its actual receive delivery.
    /// An unsolicited or old pull reply grants neither online nor sampler credit.
    pub fn peer_message(
        &mut self,
        group: GroupId<'i>,
        peer: Peer,
        message: PeerMessage<'_>,
        now: u64,
        random: &mut impl Random,
        rank: &mut impl Rank,
    ) -> Result<(), Error> {
        self.guard(now)?;
        if peer == self.local {
            return Err(Error::InvalidInput);
        }
        let index = self.peer_turn_index(group, peer)?;
        let state = &self.groups[index];
        let mut edit = state.peers.edit(peer);
        if matches!(message, PeerMessage::CheckLive) && !edit.row.needs_qualification() {
            self.now = now;
            return Ok(());
        }
        if let PeerMessage::PullReply { peers } = message {
            validate_reply(edit.row, peers)?;
            edit.row.consume_reply();
        }
        let mut turn = Turn::default();
        let mut stage = self.stage();
        self.plan_qualification(state, edit, &mut turn, &mut stage)?;
        match message {
            PeerMessage::CheckLive => {}
            PeerMessage::Push => {
                if !state.pushes.contains(&peer) {
                    if state.pushes.len() >= self.limits.peers_per_group {
                        return Err(Error::Capacity);
                    }
                    turn.push = Some(peer);
                }
            }
            PeerMessage::PullRequest => {
                let mut peers = turn.view.snapshot(&state.view, &stage)?;
                if peers.len() > MAX_PULL_REPLY_PEERS {
                    crate::sampler::shuffle(&mut peers, random)?;
                    peers.truncate(MAX_PULL_REPLY_PEERS);
                }
                stage.push(Action::PeerSend {
                    group,
                    peer,
                    message: PeerOutput::PullReply { peers },
                })?;
            }
            PeerMessage::PullReply { peers } => {
                self.plan_hints(state, peers, now, &mut turn, &mut stage)?
            }
        }
        self.accept_input(index, turn, stage, now, rank)
    }

    /// Consume an already authenticated original PULL reply after the last
    /// same-group peer channel actually closed. Only third-party hints survive.
    pub fn peer_pull_reply_after_close(
        &mut self,
        group: GroupId<'i>,
        peer: Peer,
        peers: &[Peer],
        now: u64,
    ) -> Result<(), Error> {
        self.guard(now)?;
        if peer == self.local {
            return Err(Error::InvalidInput);
        }
        let index = self.peer_turn_index(group, peer)?;
        let state = &self.groups[index];
        validate_reply(state.peers.edit(peer).row, peers)?;
        let mut stage = self.stage();
        let mut turn = Self::plan_retirement(state, peer);
        self.plan_hints(state, peers, now, &mut turn, &mut stage)?;
        self.notify_retirement(state, &turn, &mut stage)?;
        let prepared = self.prepare_input(state, turn, stage)?;
        self.publish_input(index, prepared);
        self.now = now;
        Ok(())
    }

    /// Retire one original channel's qualification and original outstanding pull.
    pub fn peer_lost(&mut self, group: GroupId<'i>, peer: Peer) -> Result<(), Error> {
        let index = self.group_index(group)?;
        let state = &self.groups[index];
        let mut stage = self.stage();
        let turn = Self::plan_retirement(state, peer);
        self.notify_retirement(state, &turn, &mut stage)?;
        let prepared = self.prepare_input(state, turn, stage)?;
        self.publish_input(index, prepared);
        Ok(())
    }

    fn plan_retirement(state: &State<'i>, peer: Peer) -> Turn {
        let slot = state.peers.find(&peer);
        let view = if state.view.contains(&peer) {
            ViewEdit::Remove(peer)
        } else {
            ViewEdit::Keep
        };
        Turn {
            subject: Subject::Retire { peer, slot },
            view,
            ..Turn::default()
        }
    }

    fn notify_retirement(
        &self,
        state: &State<'i>,
        turn: &Turn,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        if matches!(turn.view, ViewEdit::Remove(_)) {
            stage.charge_scratch(bytes(&turn.hints)?)?;
            self.stage_view(state.id, stage, |stage| {
                turn.view.snapshot(&state.view, stage)
            })?;
        }
        Ok(())
    }
}

fn validate_reply(sender: PeerState, peers: &[Peer]) -> Result<(), Error> {
    if peers.len() > MAX_PULL_REPLY_PEERS {
        return Err(Error::TooLarge);
    }
    if !sender.awaits_reply() {
        return Err(Error::Replay);
    }
    Ok(())
}
