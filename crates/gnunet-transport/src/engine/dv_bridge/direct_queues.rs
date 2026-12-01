//! Validated direct queue leases and coherent eligibility observations.

use super::super::{ClientId, Engine, Role, Route};
use crate::{PeerId, Times};
use alloc::sync::Arc;
use core::num::NonZeroU64;
use gnunet_types::{Error, MonoInstant};

/// Exact current direct queue generation, minted only by this Engine.
#[derive(Clone, Debug)]
pub struct DirectQueue {
    pub(super) owner: ClientId,
    pub(super) peer: PeerId,
    pub(super) queue: u32,
    pub(super) route: u64,
}
impl PartialEq for DirectQueue {
    fn eq(&self, other: &Self) -> bool {
        self.owner == other.owner
            && self.peer == other.peer
            && self.queue == other.queue
            && self.route == other.route
    }
}
impl Eq for DirectQueue {}
impl DirectQueue {
    pub(super) fn from_route(route: &Route) -> Self {
        Self {
            owner: route.owner.clone(),
            peer: route.description.peer,
            queue: route.description.id,
            route: route.serial,
        }
    }

    /// Original communicator MQ identity.
    pub fn owner(&self) -> &ClientId {
        &self.owner
    }
    /// Actual direct destination, distinct from a decrypted BOX sender.
    pub const fn peer(&self) -> PeerId {
        self.peer
    }
    /// Original communicator-local queue number.
    pub const fn queue(&self) -> u32 {
        self.queue
    }

    /// Order key within the issuing Engine. Use the full lease to match a queue.
    pub const fn admission_order(&self) -> u64 {
        self.route
    }

    pub(super) fn matches_communicator(&self, owner: &ClientId, peer: PeerId, queue: u32) -> bool {
        self.owner == *owner && self.peer == peer && self.queue == queue
    }
}

/// A completed observation of one Engine's eligible direct queues.
#[derive(Clone, Debug)]
pub struct DirectQueueObservation {
    instance: Arc<()>,
    revision: NonZeroU64,
    from: MonoInstant,
    until: Option<MonoInstant>,
}

/// Eligible queues at one validated monotonic sample, in admission order.
#[derive(Clone, Copy)]
pub struct DirectQueues<'a> {
    engine: &'a Engine,
    now: MonoInstant,
}

impl core::fmt::Debug for DirectQueues<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectQueues")
            .field("now", &self.now)
            .field("revision", &self.engine.routes.validity_revision())
            .finish_non_exhaustive()
    }
}

impl<'a> DirectQueues<'a> {
    /// Whether a previous completed observation still describes this view.
    pub fn unchanged_since(self, original: &DirectQueueObservation) -> bool {
        Arc::ptr_eq(&original.instance, &self.engine.instance)
            && self.engine.routes.validity_revision() == Some(original.revision)
            && self.now >= original.from
            && original.until.is_none_or(|until| self.now < until)
    }

    /// Record this view until its first eligible queue expires or validity changes.
    pub fn observation(self) -> Option<DirectQueueObservation> {
        let revision = self.engine.routes.validity_revision()?;
        let until = self
            .engine
            .routes
            .iter()
            .map(Route::valid_until)
            .filter(|&until| until > self.now.0)
            .min()
            .map(MonoInstant);
        Some(DirectQueueObservation {
            instance: self.engine.instance.clone(),
            revision,
            from: self.now,
            until,
        })
    }

    /// Visit the currently eligible leases without allocating a snapshot.
    pub fn iter(self) -> impl Iterator<Item = DirectQueue> + 'a {
        let Self { engine, now } = self;
        engine
            .routes
            .iter()
            .filter(move |r| r.valid_until() > now.0 && engine.client(&r.owner).is_ok())
            .map(DirectQueue::from_route)
    }
}

impl Engine {
    pub(super) fn dv_queue_index(&self, queue: &DirectQueue, now: u64) -> Result<usize, Error> {
        if !Arc::ptr_eq(&queue.owner.instance, &self.instance) {
            return Err(Error::Stale);
        }
        self.routes
            .position(queue.route)
            .filter(|&index| {
                let r = &self.routes[index];
                r.owner == queue.owner
                    && r.description.peer == queue.peer
                    && r.description.id == queue.queue
                    && r.valid_until() > now
                    && self.client(&r.owner).is_ok()
            })
            .ok_or(Error::Stale)
    }
    /// Mint only from an actual current validated direct route. Numeric peer/qid
    /// alone cannot be rebound after teardown or physical source replacement.
    pub fn dv_direct_queue(
        &self,
        owner: &ClientId,
        peer: PeerId,
        queue: u32,
        times: Times,
    ) -> Result<DirectQueue, Error> {
        self.validate_times(times)?;
        let c = self.client(owner)?;
        if self.clients[c].role != Role::Communicator {
            return Err(Error::PermissionDenied);
        }
        let index = self
            .routes
            .queue_index(owner, peer, queue)
            .filter(|&index| self.routes[index].valid_until() > times.monotonic().0)
            .ok_or(Error::NotReady)?;
        Ok(DirectQueue::from_route(&self.routes[index]))
    }
    /// Inspect one coherent direct-queue view with explicit time validation.
    ///
    /// # Errors
    ///
    /// Returns a clock error for an invalid sample or a regressed monotonic time.
    pub fn dv_direct_queue_view(&self, times: Times) -> Result<DirectQueues<'_>, Error> {
        self.validate_times(times)?;
        Ok(DirectQueues {
            engine: self,
            now: times.monotonic(),
        })
    }
    /// Inspect current direct routes without heap allocation. Each returned
    /// lease is revalidated at actual queue admission.
    pub fn dv_direct_queues(&self, times: Times) -> impl Iterator<Item = DirectQueue> + '_ {
        self.dv_direct_queue_view(times)
            .into_iter()
            .flat_map(DirectQueues::iter)
    }
}
