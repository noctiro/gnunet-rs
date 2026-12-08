//! Last-path retirement and the resulting CORE and communicator obligations.
use super::{ClientId, CoreResponse, Engine, FragmentAcks, Job, Output, PathState, PeerId, Role};
use alloc::collections::VecDeque;
use gnunet_types::Error;

#[derive(Clone, Copy)]
struct Retirement {
    slot: usize,
    peer: PeerId,
    paths: PathState,
    disconnect: bool,
}

impl Retirement {
    fn job(self, job: &Job) -> bool {
        job.peer_slot == self.slot && (!job.traffic.is_control() || self.paths == PathState::Absent)
    }
}

enum Effect<'a> {
    Disconnect(&'a ClientId),
    ReceiveAck(&'a ClientId, [u8; 8]),
    SendCredit(&'a ClientId),
}

impl Effect<'_> {
    fn encode(self, peer: PeerId) -> Result<Output, Error> {
        match self {
            Self::Disconnect(core) => {
                Engine::core_output(core.clone(), CoreResponse::Disconnected(peer))
            }
            Self::ReceiveAck(owner, token) => Engine::incoming_ack(owner.clone(), peer, token),
            Self::SendCredit(core) => {
                Engine::core_output(core.clone(), CoreResponse::SendCredit(peer))
            }
        }
    }
}

/// The complete bounded publication, encoded before consuming any original debt.
pub(super) struct PeerRefresh {
    retirement: Option<Retirement>,
    output: VecDeque<Output>,
}

impl Engine {
    fn peer_retirement(&self, slot: usize, paths: PathState) -> Option<Retirement> {
        let p = &self.peers[slot];
        let disconnect = p.is_connected() && paths != PathState::Reachable;
        (disconnect || paths == PathState::Absent).then_some(Retirement {
            slot,
            peer: p.id(),
            paths,
            disconnect,
        })
    }

    fn retirement_effects(&self, retirement: Retirement) -> impl Iterator<Item = Effect<'_>> {
        let ack = move |owner, token| {
            self.client(owner)
                .is_ok()
                .then_some(Effect::ReceiveAck(owner, token))
        };
        self.clients
            .iter()
            .filter(move |c| retirement.disconnect && c.role == Role::Core)
            .map(|c| Effect::Disconnect(&c.id))
            .chain(
                self.peers[retirement.slot]
                    .received
                    .iter()
                    .filter_map(move |r| {
                        let (owner, token) = r.ack.as_ref()?;
                        ack(owner, *token)
                    }),
            )
            .chain(self.held.iter().filter_map(move |h| {
                if h.peer == retirement.peer {
                    ack(&h.owner, h.token?)
                } else {
                    None
                }
            }))
            .chain(self.jobs.iter().filter_map(move |job| {
                if !retirement.job(job) {
                    return None;
                }
                let core = job.core.as_ref()?;
                self.client(core)
                    .is_ok()
                    .then_some(Effect::SendCredit(core))
            }))
    }

    pub(super) fn peer_refresh_fits(&self, slot: usize, paths: PathState) -> bool {
        self.peer_retirement(slot, paths).is_none_or(|retirement| {
            self.output
                .teardown_room(self.retirement_effects(retirement).count())
        })
    }

    pub(super) fn prepare_peer_refresh(
        &self,
        slot: usize,
        paths: PathState,
    ) -> Result<Option<PeerRefresh>, Error> {
        let retirement = self.peer_retirement(slot, paths);
        let mut output = VecDeque::new();
        if let Some(retirement) = retirement {
            let count = self.retirement_effects(retirement).count();
            if !self.output.teardown_room(count) {
                return Ok(None);
            }
            output
                .try_reserve_exact(count)
                .map_err(|_| Error::Capacity)?;
            for effect in self.retirement_effects(retirement) {
                output.push_back(effect.encode(retirement.peer)?);
            }
        }
        Ok(Some(PeerRefresh { retirement, output }))
    }

    // Physical path loss cannot be undone. Leave CORE visibility and debts
    // intact when output is busy; maintenance retries against the live paths.
    pub(super) fn refresh_peer(&mut self, slot: usize, paths: PathState) -> Result<bool, Error> {
        let Some(refresh) = self.prepare_peer_refresh(slot, paths)? else {
            return Ok(false);
        };
        self.commit_peer_refresh(refresh);
        Ok(true)
    }

    pub(super) fn commit_peer_refresh(&mut self, refresh: PeerRefresh) {
        let Some(retirement) = refresh.retirement else {
            return;
        };
        if retirement.disconnect {
            self.set_peer_connected(retirement.slot, false);
        }
        self.assemblies.discard_peer(retirement.slot);
        let peer = &mut self.peers[retirement.slot];
        peer.fragment_acks = FragmentAcks::default();
        for receipt in core::mem::take(&mut peer.received) {
            self.buffered_other -= receipt.charge;
        }
        peer.receive_release_pending = false;
        peer.core_window = 4;
        if retirement.paths == PathState::Absent {
            peer.remote_sequence = None;
            peer.remote_time = 0;
            peer.outbound_window = super::p2p::DEFAULT_WINDOW;
            peer.outbound_used = 0;
            peer.inbound_used = 0;
            peer.inbound_released = 0;
            peer.loss_anchor_sent = 0;
            peer.loss_anchor_released = 0;
            peer.flow_dirty = true;
        }
        self.held.retain(|held| {
            if held.peer != retirement.peer {
                return true;
            }
            self.buffered_other -= held.message.charge();
            false
        });
        self.retire_jobs(|job, _| retirement.job(job));
        self.output.commit_teardown(refresh.output);
    }
}
