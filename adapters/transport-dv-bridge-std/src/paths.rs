//! Reconcile eligible actor routes with the installed Engine path ledger.
use super::*;
use gnunet_transport::{Engine, monitor};

mod ledger;
pub(super) use ledger::Ledger;

const POLICY: runtime::SendPolicy = runtime::SendPolicy::Bidirectional;

impl<'id> Bridge<'id> {
    /// Install, replace or withdraw paths from one coherent Actor observation.
    /// Return true only for an actual Engine change. An unchanged observation
    /// after a successful pass needs neither path lookups nor allocations.
    pub fn sync_paths<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        times: Times,
    ) -> Result<bool, Error> {
        if !self.active || self.closing {
            return Err(Protocol::Closed.into());
        }
        let engine = server.engine();
        engine.validate_times(times)?;
        if engine.dv_current_source() != Some(&self.source) || !engine.dv_source_accepting() {
            return Err(Protocol::Stale.into());
        }
        let routing = actor.routing()?;
        let revision = routing.revision();
        if revision.is_some() && revision == self.path_revision {
            return Ok(false);
        }
        // A partial reconciliation must retry even when the actor is unchanged.
        self.path_revision = None;
        let mut desired = Vec::new();
        for candidate in routing.preferred(POLICY) {
            try_reserve_bounded(&mut desired, self.limits.paths, 1)?;
            desired.push(candidate);
        }
        let source = &self.source;
        let changed = self.paths.reconcile(
            &desired,
            |candidate| candidate.target(),
            self.limits.paths,
            server,
            |server, path| server.dv_withdraw_path(&path.id),
            |server, candidate, installed| {
                let actual = candidate.send_path()?;
                if installed.is_some_and(|path| {
                    path.route == actual.life.route
                        && path.hard == actual.life.hard
                        && path.mtu == actual.mtu
                        && path.policy == actual.policy
                }) {
                    return Ok(None);
                }
                let remaining = match actual.life.remaining() {
                    Ok(left) => left,
                    // A new observation can uncover a surviving alternative.
                    Err(Protocol::Deadline) => return Ok(None),
                    Err(error) => return Err(error),
                };
                // Atomic replacement leaves admitted native attempts with
                // their original path and settlement owners.
                let id = server.dv_install_path(
                    source,
                    *candidate.target(),
                    actual.mtu,
                    remaining,
                    times,
                )?;
                Ok(Some(Path {
                    id,
                    route: actual.life.route,
                    hard: actual.life.hard,
                    mtu: actual.mtu,
                    policy: actual.policy,
                }))
            },
        )?;
        self.path_revision = revision;
        Ok(changed)
    }

    pub(super) fn project_links(
        &self,
        engine: &Engine,
        routing: &runtime::Routing<'id, '_>,
        selector: PeerId,
    ) -> Result<monitor::Links, Protocol> {
        let target = (selector.0 != [0; 32]).then_some(selector);
        let limit = self.limits.paths.min(engine.monitor_link_limit());
        let limit = if target.is_some() {
            limit.min(1)
        } else {
            limit
        };
        let selected = target.and_then(|peer| routing.candidate(peer, POLICY));
        let all = target.is_none().then(|| routing.preferred(POLICY));
        let candidates = selected.into_iter().chain(all.into_iter().flatten());
        let mut rows = Vec::new();
        let mut installed = self.paths.iter().peekable();
        let now = Instant::now();
        for (index, candidate) in candidates.enumerate() {
            if index == limit {
                return Err(Protocol::Capacity);
            }
            let life = candidate.life()?;
            if now >= life.hard {
                continue;
            }
            let peer = candidate.target();
            let published = if target.is_some() {
                self.paths.get(peer)
            } else {
                while installed.next_if(|(key, _)| *key < peer).is_some() {}
                installed
                    .next_if(|(key, _)| *key == peer)
                    .map(|(_, path)| path)
            };
            let route = candidate.route();
            let distance = u32::try_from(route.path.len() - 2).map_err(|_| Protocol::Overflow)?;
            try_reserve_bounded(&mut rows, limit, 1)?;
            rows.push(monitor::DvLink {
                target: *peer,
                first_hop: route.path[0],
                distance,
                confirmed: published
                    .is_some_and(|path| path.route == life.route && path.hard == life.hard),
            });
        }
        Ok(monitor::Links {
            source: Some(self.source.clone()),
            rows,
        })
    }
}
