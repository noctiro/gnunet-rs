//! Stage round observations without duplicating keys or live winners.

use super::{Peer, Rank, Sampler, Vec, bytes, reserve, size_of};
use gnunet_types::Error;

struct Winner {
    peer: Peer,
    rank: [u8; 64],
}

#[derive(Default)]
pub(crate) struct Observations {
    winners: Vec<Option<Winner>>,
    count: u64,
}

impl Observations {
    pub(crate) fn bytes(&self) -> Result<usize, Error> {
        bytes(&self.winners)
    }

    pub(crate) fn publish(self, sampler: &mut Sampler) {
        debug_assert!(self.count == 0 || self.winners.len() == sampler.slots.len());
        for (slot, winner) in sampler.slots.iter_mut().zip(self.winners) {
            if let Some(winner) = winner {
                slot.winner = Some(winner.peer);
                slot.rank = winner.rank;
            }
            slot.observed += self.count;
        }
    }
}

impl Sampler {
    pub(crate) fn prepare_observations(
        &self,
        mut peers: impl Iterator<Item = Peer>,
        rank: &mut impl Rank,
        budget: usize,
    ) -> Result<Observations, Error> {
        let Some(first) = peers.next() else {
            return Ok(Observations::default());
        };
        let minimum = self
            .slots
            .len()
            .checked_mul(size_of::<Option<Winner>>())
            .ok_or(Error::Overflow)?;
        if minimum > budget {
            return Err(Error::Capacity);
        }
        let mut change = Observations::default();
        reserve(&mut change.winners, self.slots.len())?;
        if change.bytes()? > budget {
            return Err(Error::Capacity);
        }
        change.winners.resize_with(self.slots.len(), || None);
        // Keep the original peer/slot rank order and the first winner on a tie.
        for peer in core::iter::once(first).chain(peers) {
            change.count = change.count.checked_add(1).ok_or(Error::Overflow)?;
            for (slot, winner) in self.slots.iter().zip(&mut change.winners) {
                slot.observed
                    .checked_add(change.count)
                    .ok_or(Error::Overflow)?;
                let current = winner
                    .as_ref()
                    .map(|proposal| &proposal.peer)
                    .or(slot.winner.as_ref());
                if current == Some(&peer) {
                    continue;
                }
                let next = rank.rank(&slot.key, &peer)?;
                let current_rank = winner
                    .as_ref()
                    .map_or(&slot.rank, |proposal| &proposal.rank);
                if current.is_none() || next < *current_rank {
                    *winner = Some(Winner { peer, rank: next });
                }
            }
        }
        Ok(change)
    }
}
