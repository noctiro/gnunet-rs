//! Stage distinct PULL candidates in their original wire order.

use super::super::storage::reserve_staging;
use super::*;

pub(super) enum Hint {
    Write(RowEdit),
    Pull(Peer),
}

struct Batch<'a, 'i> {
    state: &'a State<'i>,
    now: u64,
    pending_close: bool,
    scratch: usize,
    candidates: usize,
    effect_limit: usize,
}

impl<'i> Service<'i> {
    pub(super) fn plan_hints(
        &self,
        state: &State<'i>,
        peers: &[Peer],
        now: u64,
        turn: &mut Turn,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        if peers.is_empty() {
            return Ok(());
        }
        let mut batch = Batch {
            state,
            now,
            pending_close: self.effects.group_closing(state.id),
            scratch: 0,
            candidates: peers.len(),
            effect_limit: hint_effect_limit(stage, peers.len())?,
        };
        if let [peer] = peers {
            return self.plan_hint(&batch, *peer, turn, stage);
        }
        let mut order = Vec::new();
        let minimum = peers
            .len()
            .checked_mul(size_of::<u16>())
            .ok_or(Error::Overflow)?;
        let mandatory = turn.additions().minimum_bytes(state)?;
        if self
            .candidate_space(stage, add(mandatory, minimum)?, 0)?
            .is_none()
        {
            return Ok(());
        }
        reserve(&mut order, peers.len())?;
        batch.scratch = bytes(&order)?;
        if batch.scratch > minimum
            && self
                .candidate_space(stage, add(mandatory, batch.scratch)?, 0)?
                .is_none()
        {
            return Ok(());
        }
        let len = u16::try_from(peers.len()).map_err(|_| Error::TooLarge)?;
        order.extend(0..len);
        order.sort_unstable_by_key(|&index| (&peers[usize::from(index)], index));
        order.dedup_by_key(|index| peers[usize::from(*index)]);
        order.sort_unstable();
        batch.candidates = order.len();
        batch.effect_limit = hint_effect_limit(stage, batch.candidates)?;
        for index in order {
            self.plan_hint(&batch, peers[usize::from(index)], turn, stage)?;
        }
        Ok(())
    }

    fn plan_hint(
        &self,
        batch: &Batch<'_, 'i>,
        peer: Peer,
        turn: &mut Turn,
        stage: &mut Stage<'i>,
    ) -> Result<(), Error> {
        let state = batch.state;
        if peer == self.local
            || turn.retired_peer() == Some(peer)
            || (batch.pending_close && self.peer_closing(state.id, peer))
        {
            return Ok(());
        }
        let edit = turn.effective_peer(state, peer);
        let mut counts = turn.additions();
        let limit = self.limits.peers_per_group;
        let (mut hint, probe) = if edit.row.is_online() {
            if state.pulls.contains(&peer)
                || turn.pull == Some(peer)
                || state.pulls.len() + counts.pulls >= limit
            {
                return Ok(());
            }
            counts.pulls += 1;
            (Hint::Pull(peer), false)
        } else {
            let probe = edit.row.needs_probe();
            if !probe && edit.row.pull_discovered {
                return Ok(());
            }
            if edit.slot.is_none() {
                if state.peers.len() + counts.peers >= limit {
                    return Ok(());
                }
                counts.peers += 1;
            }
            (Hint::Write(edit), probe)
        };
        let effects = if probe { PROBE_EFFECTS } else { 0 };
        let needed = add(turn.hints.len(), 1)?;
        let journal = needed
            .max(turn.hints.capacity())
            .checked_mul(size_of::<Hint>())
            .ok_or(Error::Overflow)?;
        let minimum = add(journal, add(batch.scratch, counts.minimum_bytes(state)?)?)?;
        let Some(mut spare) = self.candidate_space(stage, minimum, effects)? else {
            return Ok(());
        };
        reserve_staging(&mut turn.hints, needed, batch.candidates, &mut spare)?;
        let required = add(stage.effects.len(), effects)?;
        stage
            .effects
            .reserve_staging(required, batch.effect_limit, &mut spare)?;
        if let Hint::Write(edit) = &mut hint {
            edit.row.pull_discovered = true;
            edit.row
                .start_probe(state.id, peer, batch.now, state.config.probe_timeout, stage)?;
            turn.hinted_peers += usize::from(edit.slot.is_none());
        } else {
            turn.hinted_pulls += 1;
        }
        turn.hints.push(hint);
        Ok(())
    }
}

fn hint_effect_limit(stage: &Stage<'_>, candidates: usize) -> Result<usize, Error> {
    let maximum = candidates
        .checked_mul(PROBE_EFFECTS)
        .ok_or(Error::Overflow)?;
    Ok(stage.max_effects.min(add(stage.effects.len(), maximum)?))
}
