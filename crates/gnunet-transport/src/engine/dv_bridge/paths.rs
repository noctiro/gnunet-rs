//! Peer route publication. Installed generations outlive their send eligibility.
use super::{Duration, Engine, Error, Output, OwnedFrame, Peer, PeerId, Role, Source, Times};
use crate::{dv::BoxMtu, engine::message};
use alloc::{sync::Arc, vec::Vec};
use core::num::NonZeroU64;
use gnunet_client::transport::Response as CoreResponse;
use gnunet_types::MonoInstant;

/// Identity of one installed virtual path, valid for its original Engine only.
#[derive(Clone, Debug)]
pub struct PathId {
    instance: Arc<()>,
    pub(super) key: PathKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PathKey {
    pub(super) slot: usize,
    pub(super) generation: NonZeroU64,
}

impl PathKey {
    pub(super) fn branded(self, instance: &Arc<()>) -> PathId {
        PathId {
            instance: instance.clone(),
            key: self,
        }
    }
}

impl PartialEq for PathId {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && Arc::ptr_eq(&self.instance, &other.instance)
    }
}

impl Eq for PathId {}

pub(in crate::engine) struct InstalledPath {
    generation: NonZeroU64,
    deadline: MonoInstant,
    mtu: BoxMtu,
}

impl Peer {
    fn live_path(&self, now: u64) -> Option<&InstalledPath> {
        self.installed_path
            .as_ref()
            .filter(|path| path.deadline.0 > now)
    }

    pub(in crate::engine) fn virtual_mtu(&self, now: u64) -> Option<BoxMtu> {
        self.live_path(now).map(|path| path.mtu)
    }
}

impl Engine {
    pub(in crate::engine) fn virtual_path(
        &self,
        slot: usize,
        now: u64,
    ) -> Option<(PathId, BoxMtu)> {
        let path = self.peers[slot].live_path(now)?;
        Some((self.path_id(slot, path.generation), path.mtu))
    }

    fn path_id(&self, slot: usize, generation: NonZeroU64) -> PathId {
        PathKey { slot, generation }.branded(&self.instance)
    }

    // Keep this resolver independent of time: the host must be able to
    // withdraw its original generation after it stops carrying traffic.
    pub(super) fn dv_path_peer(&self, id: &PathId) -> Result<&Peer, Error> {
        if !self.dv_accepting() || !Arc::ptr_eq(&id.instance, &self.instance) {
            return Err(Error::Stale);
        }
        self.peers
            .get(id.key.slot)
            .filter(|peer| {
                peer.installed_path
                    .as_ref()
                    .is_some_and(|path| path.generation == id.key.generation)
            })
            .ok_or(Error::Stale)
    }

    pub(super) fn dv_clear_paths(&mut self) {
        for peer in self.peers.iter_mut() {
            peer.installed_path = None;
        }
    }

    /// Install a route observed by the current host actor with its remaining
    /// lifetime sampled in Engine coordinates. A same-peer replacement keeps
    /// the connection, Jobs and admitted callbacks, and cancels old staging.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale source, invalid time or lifetime, or
    /// insufficient peer or output storage. Refusals leave the path intact.
    pub fn dv_install_path(
        &mut self,
        source: &Source,
        peer: PeerId,
        mtu: BoxMtu,
        remaining: Duration,
        times: Times,
    ) -> Result<PathId, Error> {
        self.dv_check_source(source)?;
        self.validate_times(times)?;
        if remaining.0 == 0 || remaining.0 == u64::MAX {
            return Err(Error::Deadline);
        }
        let now = times.monotonic();
        let deadline = now
            .0
            .checked_add(remaining.0)
            .filter(|&end| end != u64::MAX)
            .map(MonoInstant)
            .ok_or(Error::Overflow)?;
        let generation = self
            .dv_bridge
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)?;
        let admission = self.reserve_peer(peer)?;
        let mut notify = Vec::new();
        if admission
            .existing()
            .is_none_or(|slot| !self.peers[slot].is_connected())
        {
            let cores = || {
                self.clients
                    .iter()
                    .filter(|client| client.role == Role::Core)
            };
            let count = cores().count();
            if !self.output_room(count) {
                return Err(Error::WouldBlock);
            }
            notify
                .try_reserve_exact(count)
                .map_err(|_| Error::Capacity)?;
            for client in cores() {
                let mut bytes = message(0, 40)?;
                CoreResponse::Connected(peer).encode(&mut bytes)?;
                notify.push(Output::Frame {
                    client: client.id.clone(),
                    bytes: OwnedFrame::new(bytes).into(),
                });
            }
        }

        self.commit_time(times);
        self.dv_bridge.serial = generation.get();
        let slot = self.peers.commit(admission, now.0);
        let peer = &mut self.peers[slot];
        let previous = peer.installed_path.replace(InstalledPath {
            generation,
            deadline,
            mtu,
        });
        peer.flow_dirty = true;
        self.set_peer_connected(slot, true);
        self.output.extend(notify);
        if let Some(previous) = previous {
            self.dv_bridge.cancel_replaced_staging(previous.generation);
        }
        Ok(self.path_id(slot, generation))
    }

    /// Withdraw the exact installed path, even after its deadline.
    /// Admitted attempts retain their original callback debt.
    ///
    /// # Errors
    ///
    /// A stale path or full output queue leaves the peer intact. Errors while
    /// encoding notifications during refresh can follow successful removal.
    pub fn dv_withdraw_path(&mut self, id: &PathId) -> Result<(), Error> {
        let peer = self.dv_path_peer(id)?.id();
        let slot = id.key.slot;
        let direct = self.routes.direct_paths(peer, self.last_monotonic);
        if !self.output_room(self.refresh_outputs(slot, direct)?) {
            return Err(Error::WouldBlock);
        }
        self.peers[slot].installed_path = None;
        self.dv_bridge.cancel_withdrawn_path(slot);
        self.refresh_peer(slot, direct)
    }
}
