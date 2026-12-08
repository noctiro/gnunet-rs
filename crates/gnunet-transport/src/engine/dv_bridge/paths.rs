//! Peer route publication. Installed generations outlive their send eligibility.
use super::{Duration, Engine, Error, Peer, PeerId, Source, Times};
use crate::dv::BoxMtu;
use alloc::sync::Arc;
use core::num::NonZeroU64;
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

impl Engine {
    fn live_path<'p>(&self, peer: &'p Peer, now: u64) -> Option<&'p InstalledPath> {
        peer.installed_path
            .as_ref()
            .filter(|path| self.dv_accepting() && path.deadline.0 > now)
    }

    pub(in crate::engine) fn virtual_mtu(&self, peer: &Peer, now: u64) -> Option<BoxMtu> {
        self.live_path(peer, now).map(|path| path.mtu)
    }

    pub(in crate::engine) fn virtual_path(
        &self,
        slot: usize,
        now: u64,
    ) -> Option<(PathId, BoxMtu)> {
        let path = self.live_path(&self.peers[slot], now)?;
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

    // Retiring the source disables every virtual route immediately. Keep its
    // installed rows until the corresponding output can be published.
    pub(super) fn dv_retire_paths(&mut self) -> Result<(), Error> {
        debug_assert!(!self.dv_accepting());
        for slot in 0..self.peers.len() {
            if self.peers[slot].installed_path.is_none() {
                continue;
            }
            let paths = self.peer_paths(slot, self.last_monotonic);
            if !self.refresh_peer(slot, paths)? {
                return Err(Error::WouldBlock);
            }
            self.peers[slot].installed_path = None;
        }
        Ok(())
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
        let notify = self.prepare_peer_connect(admission.existing(), peer, 0)?;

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
    /// A stale path, busy output queue or failed notification allocation
    /// leaves the peer intact.
    pub fn dv_withdraw_path(&mut self, id: &PathId) -> Result<(), Error> {
        let peer = self.dv_path_peer(id)?.id();
        let slot = id.key.slot;
        let direct = self.routes.direct_paths(peer, self.last_monotonic);
        let refresh = self
            .prepare_peer_refresh(slot, direct)?
            .ok_or(Error::WouldBlock)?;
        self.peers[slot].installed_path = None;
        self.dv_bridge.cancel_withdrawn_path(slot);
        self.commit_peer_refresh(refresh);
        Ok(())
    }
}
