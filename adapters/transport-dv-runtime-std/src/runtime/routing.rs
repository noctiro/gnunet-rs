//! A single local routing observation for native path publication.
use super::*;
use core::num::NonZeroU64;
use gnunet_transport::dv::routes::{Candidate, IndexedView, Revision, Route};

/// Local equality key for the routes, direct first-hop availability and source
/// hard limit observed by one actor. It grants no send or native authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathRevision<'id> {
    routes: Revision<'id>,
    reachability: NonZeroU64,
    source_hard: Instant,
}

/// Borrow the actor's routes and direct neighbours for a single clock sample.
pub struct Routing<'id, 'routes> {
    routes: IndexedView<'id, 'routes>,
    neighbours: &'routes Neighbours<'id>,
    anchor: Instant,
    source_hard: Instant,
    frame_bytes: usize,
}

/// An eligible alternative from one route observation, with that observation's
/// native/source coordinates available for publication.
pub struct PathCandidate<'view, 'id, 'routes> {
    view: &'view Routing<'id, 'routes>,
    candidate: Candidate<'id, 'routes>,
    policy: SendPolicy,
}

impl<'id, 'routes> PathCandidate<'_, 'id, 'routes> {
    /// Final peer of the admitted path.
    pub fn target(&self) -> &'routes PeerId {
        self.candidate.target()
    }

    /// Original route metadata for monitoring. It grants no fresh authority.
    pub fn route(&self) -> Route<'id, 'routes> {
        self.candidate.route()
    }

    /// Original fixed route lifetime, bounded by the same source.
    pub fn life(&self) -> Result<RouteLife<'id>, Protocol> {
        self.view.life(&self.route())
    }

    /// Derive the native path for this candidate. The caller still checks
    /// remaining lifetime at the point of actual publication.
    pub fn send_path(&self) -> Result<SendPath<'id>, Protocol> {
        self.view.send_path_for(&self.route(), self.policy)
    }
}

impl<'id, 'routes> Routing<'id, 'routes> {
    /// Local change detection for a completed reconciliation. When absent,
    /// callers must compare the paths each time.
    pub fn revision(&self) -> Option<PathRevision<'id>> {
        Some(PathRevision {
            routes: self.routes.revision()?,
            reachability: self.neighbours.reachability()?,
            source_hard: self.source_hard,
        })
    }

    fn reachable(&self, peer: PeerId) -> bool {
        self.neighbours.first(peer).is_some()
    }

    /// Visit the preferred eligible route per target in ascending peer order.
    pub fn preferred(
        &self,
        policy: SendPolicy,
    ) -> impl Iterator<Item = PathCandidate<'_, 'id, 'routes>> {
        self.routes
            .preferred(policy, |peer| self.reachable(peer))
            .map(move |candidate| PathCandidate {
                view: self,
                candidate,
                policy,
            })
    }

    /// Look up the preferred eligible alternative for a single target.
    pub fn candidate(
        &self,
        target: PeerId,
        policy: SendPolicy,
    ) -> Option<PathCandidate<'_, 'id, 'routes>> {
        Some(PathCandidate {
            view: self,
            candidate: self
                .routes
                .candidate(target, policy, |peer| self.reachable(peer))?,
            policy,
        })
    }

    /// Derive the path's inner MTU and native deadline at this observation.
    /// Check its remaining lifetime again before publishing or sending.
    pub fn send_path(
        &self,
        target: PeerId,
        policy: SendPolicy,
    ) -> Result<Option<SendPath<'id>>, Protocol> {
        self.candidate(target, policy)
            .map(|candidate| candidate.send_path())
            .transpose()
    }

    fn send_path_for(
        &self,
        route: &Route<'id, 'routes>,
        policy: SendPolicy,
    ) -> Result<SendPath<'id>, Protocol> {
        let hops = route.path.len().checked_sub(1).ok_or(Protocol::Malformed)?;
        let mtu = dv::BoxMtu::new(self.frame_bytes, hops)?;
        Ok(SendPath {
            policy,
            life: self.life(route)?,
            mtu,
            rtt: route.rtt,
        })
    }

    fn life(&self, route: &Route<'id, 'routes>) -> Result<RouteLife<'id>, Protocol> {
        let hard = self
            .anchor
            .checked_add(std::time::Duration::from_micros(route.until.0))
            .ok_or(Protocol::Overflow)?
            .min(self.source_hard);
        Ok(RouteLife {
            route: route.id,
            hard,
            freshness: route.freshness,
        })
    }
}

impl<'id, J, const N: usize> Runtime<'id, '_, '_, '_, '_, J, N> {
    /// Validate the source and apply route expiration once for related lookups.
    pub fn routing(&mut self) -> Result<Routing<'id, '_>, Error> {
        self.live()?;
        self.now()?;
        let now = self.monotonic()?;
        let routes = self.routes.view(now)?.indexed().ok_or(Protocol::Conflict)?;
        Ok(Routing {
            routes,
            neighbours: &self.neighbours,
            anchor: Instant::from_std(self.anchor),
            source_hard: self.source_hard,
            frame_bytes: self.limits.frame_bytes,
        })
    }

    /// Usable path, including signature-verified bidirectional inverse routes.
    /// Passive freshness and unknown RTT remain unchanged.
    pub fn send_path(&mut self, target: PeerId) -> Result<Option<SendPath<'id>>, Error> {
        self.send_path_with_policy(target, SendPolicy::Bidirectional)
    }

    /// Select with explicit evidence requirements and the original native
    /// route/source deadline. Exact send admission still revalidates the lease.
    pub fn send_path_with_policy(
        &mut self,
        target: PeerId,
        policy: SendPolicy,
    ) -> Result<Option<SendPath<'id>>, Error> {
        Ok(self
            .routing()?
            .send_path(target, policy)?
            .filter(|path| Instant::now() < path.life.hard))
    }
}
