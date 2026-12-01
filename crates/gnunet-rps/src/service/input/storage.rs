//! Reserve append space without modifying a group's live allocations.

use super::super::peers::PeerGrowth;
use super::super::storage::{growth, install, minimum};
use super::super::{Limits, Peer, State, add, bytes};
use alloc::vec::Vec;
use gnunet_types::Error;

#[derive(Clone, Copy, Default)]
pub(super) struct Additions {
    pub(super) peers: usize,
    pub(super) view: usize,
    pub(super) pushes: usize,
    pub(super) pulls: usize,
}

impl Additions {
    pub(super) fn minimum_bytes(self, state: &State<'_>) -> Result<usize, Error> {
        add(
            add(
                state
                    .peers
                    .growth_for(self.peers, 0)?
                    .minimum_bytes(&state.peers)?,
                minimum(&state.view, self.view)?,
            )?,
            add(
                minimum(&state.pushes, self.pushes)?,
                minimum(&state.pulls, self.pulls)?,
            )?,
        )
    }

    pub(super) fn reserve(
        self,
        state: &State<'_>,
        limits: Limits,
        mut spare: usize,
    ) -> Result<Growth, Error> {
        Ok(Growth {
            peers: state.peers.growth_for(self.peers, 0)?.reserve(
                &state.peers,
                limits.peers_per_group,
                &mut spare,
            )?,
            view: growth(&state.view, self.view, state.config.view_size, &mut spare)?,
            pushes: growth(
                &state.pushes,
                self.pushes,
                limits.peers_per_group,
                &mut spare,
            )?,
            pulls: growth(&state.pulls, self.pulls, limits.peers_per_group, &mut spare)?,
        })
    }
}

pub(super) struct Growth {
    peers: PeerGrowth,
    view: Vec<Peer>,
    pushes: Vec<Peer>,
    pulls: Vec<Peer>,
}

impl Growth {
    pub(super) fn bytes(&self) -> Result<usize, Error> {
        add(
            add(self.peers.bytes()?, bytes(&self.view)?)?,
            add(bytes(&self.pushes)?, bytes(&self.pulls)?)?,
        )
    }

    pub(super) fn install(self, state: &mut State<'_>) {
        self.peers.install(&mut state.peers);
        install(self.view, &mut state.view);
        install(self.pushes, &mut state.pushes);
        install(self.pulls, &mut state.pulls);
    }
}
