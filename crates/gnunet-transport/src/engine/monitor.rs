//! Original physical observation owners, separate from traffic/route authority.
use super::*;
use gnunet_wire::official::{
    SharedFrame,
    transport_monitor::{self as wire, Monitor, Request, Response},
};

mod pending;
mod queues;
#[cfg(test)]
mod tests;
use pending::{Budget, Pending, encode};
use queues::Queues;

/// Diagnostic absolute target. An unrepresentable timestamp is NEVER, never
/// a new routing/validation failure or a wrapped finite clock value.
pub(super) fn next_absolute(times: Times, delay: u64) -> u64 {
    times
        .absolute_after(RelativeTime::from_micros(delay))
        .map(|t| t.as_micros())
        .unwrap_or(u64::MAX)
}

/// Read-only current Actor path, supplied by the actual native DV bridge.
/// This never installs a route, confirms a peer or grants transmission authority.
#[derive(Clone, Copy, Debug)]
pub struct DvLink {
    /// Actual final Actor route target.
    pub target: PeerId,
    /// Actual direct first hop of that original current path.
    pub first_hop: PeerId,
    /// Intermediate vector count from the actual path.
    pub distance: u32,
    /// The same route generation is installed in the original Bridge.
    pub confirmed: bool,
}
/// One synchronous original-source projection. It contains no native work.
pub struct Links {
    /// Original Engine-minted Actor source, if it is accepting DV work.
    pub source: Option<dv_bridge::Source>,
    /// Actual bounded current Actor path observations.
    pub rows: Vec<DvLink>,
}
impl Links {
    /// Empty DV projection when the owner has no source accepting DV work.
    pub fn direct() -> Self {
        Self {
            source: None,
            rows: Vec::new(),
        }
    }
}
/// Exact original slow/failed observation owner. Retirement is not a wire gap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Retirement {
    /// Original physical local IPC owner, never a replacement source.
    pub client: ClientId,
    /// Original resource/source refusal that required physical retirement.
    pub reason: Error,
}

struct Subscriber {
    client: ClientId,
    selector: PeerId,
    continuous: bool,
    source: Option<dv_bridge::Source>,
    pending: Pending,
    failed: Option<Error>,
}

impl Subscriber {
    fn fail(&mut self, reason: Error) {
        self.failed.get_or_insert(reason);
        self.pending.clear();
    }

    fn prepare(&mut self, size: usize) -> Option<Target<'_>> {
        match self.pending.reserve_frame(size) {
            Ok(()) => Some(Target(self)),
            Err(error) => {
                self.fail(error);
                None
            }
        }
    }
}

struct Target<'a>(&'a mut Subscriber);

impl Target<'_> {
    fn send(self, frame: Result<FrameStorage, Error>) {
        if let Err(error) = frame.and_then(|frame| self.0.pending.push_reserved(frame)) {
            self.0.fail(error);
        }
    }
}

pub(super) struct Book {
    subscribers: Vec<Subscriber>,
    queues: Queues,
    clients: usize,
    budget: Budget,
    cursor: usize,
    dirty: bool,
}
fn selected(selector: PeerId, peer: PeerId) -> bool {
    selector.0 == [0; 32] || selector == peer
}
impl Book {
    pub(super) fn new(l: Limits) -> Result<Self, Error> {
        let frames = l
            .queues
            .max(l.peers)
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let bytes = l
            .queues
            .max(l.peers)
            .checked_mul(wire::LINK_BYTES + 1)
            .and_then(|n| n.checked_add(l.control_bytes))
            .ok_or(Error::Overflow)?;
        gnunet_resources::validate_array_capacity::<Subscriber>(l.clients)?;
        Ok(Self {
            subscribers: Vec::new(),
            queues: Queues::default(),
            clients: l.clients,
            budget: Budget { frames, bytes },
            cursor: 0,
            dirty: false,
        })
    }
    pub(super) fn invalidate(&mut self) {
        self.dirty = true;
    }
    fn watching(&self) -> bool {
        self.subscribers
            .iter()
            .any(|s| s.continuous && s.failed.is_none())
    }
    fn broadcast(subscribers: &mut [Subscriber], report: Monitor<'_>) {
        let targets = subscribers.iter_mut().filter(|s| {
            s.continuous && s.failed.is_none() && selected(s.selector, PeerId(report.peer))
        });
        let response = Response::Monitor(report);
        let size = match response.encoded_len() {
            Ok(size) => size,
            Err(error) => {
                for target in targets {
                    target.fail(error);
                }
                return;
            }
        };
        let mut targets = targets.filter_map(|target| target.prepare(size));
        let Some(first) = targets.next() else {
            return;
        };
        let Some(second) = targets.next() else {
            first.send(encode(response, size).map(Into::into));
            return;
        };
        let rest = core::iter::once(second).chain(targets);
        match encode(response, size).map(SharedFrame::try_new) {
            Ok(Ok(frame)) => {
                first.send(Ok(frame.clone().into()));
                for target in rest {
                    target.send(Ok(frame.clone().into()));
                }
            }
            Ok(Err(rejected)) => {
                // Reference count allocation is optional; keep the first
                // encoded frame and let each later target try independently.
                first.send(Ok(rejected.value.into()));
                for target in rest {
                    target.send(encode(response, size).map(Into::into));
                }
            }
            Err(error) => {
                first.send(Err(error));
                for target in rest {
                    target.send(Err(error));
                }
            }
        }
    }
    fn refresh(&mut self, routes: &Routes, callbacks: &Callbacks) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        if self.watching() {
            let subscribers = &mut self.subscribers;
            let result = self
                .queues
                .update(routes, callbacks, self.budget.bytes, |report| {
                    Self::broadcast(subscribers, report);
                });
            if let Err(error) = result {
                self.fail_all(error);
            }
        }
        self.release_idle_queues();
    }
    fn release_idle_queues(&mut self) {
        if !self.watching() {
            self.queues = Queues::default();
        }
    }
    fn initial_frames<'a>(
        views: impl Iterator<Item = Monitor<'a>>,
        peer: PeerId,
        one_shot: bool,
        budget: Budget,
    ) -> Result<Pending, Error> {
        let mut frames = Pending::new(budget);
        for report in views.filter(|report| selected(peer, PeerId(report.peer))) {
            frames.push(Response::Monitor(report))?;
        }
        if one_shot {
            frames.push(Response::MonitorEnd)?;
        }
        Ok(frames)
    }
    fn subscribe(
        &mut self,
        client: ClientId,
        peer: PeerId,
        one_shot: bool,
        routes: &Routes,
        callbacks: &Callbacks,
    ) -> Result<(), Error> {
        self.refresh(routes, callbacks);
        let result = (|| {
            let frames = if self.watching() {
                Self::initial_frames(self.queues.reports(), peer, one_shot, self.budget)?
            } else if one_shot {
                Queues::once(routes, callbacks, self.budget.bytes, |current| {
                    Self::initial_frames(current.reports(), peer, true, self.budget)
                })?
            } else {
                self.queues
                    .update(routes, callbacks, self.budget.bytes, |_| {})?;
                Self::initial_frames(self.queues.reports(), peer, false, self.budget)?
            };
            self.admit(client, peer, !one_shot, None, frames)
        })();
        self.release_idle_queues();
        result
    }
    fn fail_all(&mut self, error: Error) {
        for s in &mut self.subscribers {
            s.fail(error)
        }
    }
    fn admit(
        &mut self,
        client: ClientId,
        selector: PeerId,
        continuous: bool,
        source: Option<dv_bridge::Source>,
        pending: Pending,
    ) -> Result<(), Error> {
        if let Some(i) = self.subscribers.iter().position(|s| s.client == client) {
            let old = &mut self.subscribers[i];
            if old.continuous || old.failed.is_some() {
                return Err(Error::Conflict);
            }
            old.pending.append(pending)?;
            old.continuous = continuous;
            old.selector = selector;
            if old.source.is_none() {
                old.source = source;
            }
            return Ok(());
        }
        gnunet_resources::try_reserve_bounded(&mut self.subscribers, self.clients, 1)?;
        self.subscribers.push(Subscriber {
            client,
            selector,
            continuous,
            source,
            pending,
            failed: None,
        });
        Ok(())
    }
    pub(super) fn output(&mut self) -> Option<Output> {
        let count = self.subscribers.len();
        for n in 0..count {
            let i = (self.cursor + n) % count;
            let s = &mut self.subscribers[i];
            if s.failed.is_some() {
                continue;
            }
            if let Some(bytes) = s.pending.pop() {
                let client = s.client.clone();
                self.cursor = (i + 1) % count;
                return Some(Output::Frame { client, bytes });
            }
        }
        None
    }
    pub(super) fn retire_source(&mut self, source: &dv_bridge::Source) {
        for s in &mut self.subscribers {
            if s.source.as_ref() == Some(source) {
                s.fail(Error::StaleGeneration)
            }
        }
    }
    pub(super) fn close(&mut self, id: &ClientId) {
        self.subscribers.retain(|s| s.client != *id);
        self.release_idle_queues();
    }
}
impl Engine {
    /// Bound for actual host projection, not a count of available routes.
    pub fn monitor_link_limit(&self) -> usize {
        self.limits.peers
    }
    pub(super) fn refresh_monitors(&mut self) {
        self.monitor.refresh(&self.routes, &self.callbacks);
    }
    /// Take a real original observation refusal; the host physically closes
    /// this exact source and reports the original cause, without a private gap.
    pub fn take_monitor_retirement(&mut self) -> Option<Retirement> {
        let i = self
            .monitor
            .subscribers
            .iter()
            .position(|s| s.failed.is_some())?;
        let s = self.monitor.subscribers.remove(i);
        Some(Retirement {
            client: s.client,
            reason: s.failed?,
        })
    }
    pub(super) fn monitor_start(
        &mut self,
        id: &ClientId,
        request: Request,
    ) -> Result<ReceiveOutcome, Error> {
        let Request::Monitor { one_shot, peer } = request else {
            return Err(Error::Unsupported);
        };
        let i = self.client(id)?;
        if self.clients[i].role != Role::Unregistered {
            return Err(Error::PermissionDenied);
        }
        self.monitor.subscribe(
            id.clone(),
            PeerId(peer),
            one_shot,
            &self.routes,
            &self.callbacks,
        )?;
        self.clients[i].role = Role::Monitor;
        Ok(ReceiveOutcome::Accepted)
    }
    /// Enumerate a finite read-only projection from the original current Actor.
    /// Call the provider only for a validated request, without allowing it to
    /// mutate the engine between validation and application of its projection.
    pub fn receive_links_at(
        &mut self,
        id: &ClientId,
        input: &[u8],
        times: Times,
        signer: &impl Signer,
        project: impl FnOnce(&Self, PeerId) -> Result<Links, Error>,
    ) -> Result<ReceiveOutcome, Error> {
        self.validate_times(times)?;
        if signer.identity() != self.identity {
            return Err(Error::Authentication);
        }
        let client = self.client(id)?;
        self.receive_links_from(client, input, times, project)
    }

    pub(super) fn receive_links_from(
        &mut self,
        client: usize,
        input: &[u8],
        times: Times,
        project: impl FnOnce(&Self, PeerId) -> Result<Links, Error>,
    ) -> Result<ReceiveOutcome, Error> {
        if self.clients[client].role != Role::Unregistered {
            return Err(Error::PermissionDenied);
        }
        let Request::Links {
            include_unconfirmed,
            peer,
        } = Request::decode(input)?
        else {
            return Err(Error::Unsupported);
        };
        let peer = PeerId(peer);
        let links = project(self, peer)?;
        let source = self
            .dv_current_source()
            .filter(|_| self.dv_source_accepting());
        if links.source.as_ref() != source || (source.is_none() && !links.rows.is_empty()) {
            return Err(Error::StaleGeneration);
        }
        if links.rows.len() > self.limits.peers {
            return Err(Error::Capacity);
        }
        self.time_at(times)?;
        let mut frames = Pending::new(self.monitor.budget);
        for p in self.peers.iter() {
            if !selected(peer, p.id()) {
                continue;
            }
            let paths = self.routes.direct_paths(p.id(), self.last_monotonic);
            let direct = paths == PathState::Reachable;
            if !direct && links.rows.iter().any(|r| r.target == p.id()) {
                continue;
            }
            if paths == PathState::Absent {
                continue;
            }
            if !include_unconfirmed && !direct {
                continue;
            }
            self.append_link(
                &mut frames,
                ObservedPath::Direct {
                    peer: p.id(),
                    confirmed: direct,
                },
            )?;
        }
        for (i, r) in links.rows.iter().enumerate() {
            if !selected(peer, r.target)
                || (!include_unconfirmed && !r.confirmed)
                || links.rows[..i].iter().any(|old| old.target == r.target)
            {
                continue;
            }
            if self
                .routes
                .for_peer(r.target)
                .any(|q| q.valid_until() > self.last_monotonic)
            {
                continue;
            }
            if self
                .routes
                .for_peer(r.first_hop)
                .all(|q| q.valid_until() <= self.last_monotonic)
            {
                continue;
            }
            self.append_link(&mut frames, ObservedPath::DistanceVector(*r))?;
        }
        // The END is constructed only after the original actual selection was
        // completely prepared. No queue admission is called a whole write.
        frames.push(Response::LinksEnd)?;
        self.monitor.admit(
            self.clients[client].id.clone(),
            peer,
            false,
            links.source,
            frames,
        )?;
        Ok(ReceiveOutcome::Accepted)
    }
    fn append_link(&self, frames: &mut Pending, path: ObservedPath) -> Result<(), Error> {
        let (target, first_hop, confirmed, distance, route) = match path {
            ObservedPath::Direct { peer, confirmed } => (peer, peer, confirmed, 0, 0),
            ObservedPath::DistanceVector(link) => (
                link.target,
                link.first_hop,
                link.confirmed,
                link.distance,
                1,
            ),
        };
        let slot = self.peers.position(target);
        let p = slot.map(|slot| &self.peers[slot]);
        let mut names = Vec::new();
        let mut prefixes: Vec<&[u8]> = Vec::new();
        let mut queues = 0u32;
        for q in self.routes.for_peer(first_hop) {
            queues = queues.checked_add(1).ok_or(Error::Overflow)?;
            if let Some(prefix) = self
                .clients
                .iter()
                .find(|c| c.id == q.owner)
                .and_then(|c| c.prefix.as_deref())
            {
                if prefix.is_empty() || prefixes.contains(&prefix) {
                    continue;
                }
                let size = names
                    .len()
                    .checked_add(prefix.len())
                    .and_then(|n| n.checked_add(usize::from(!names.is_empty())))
                    .ok_or(Error::Overflow)?;
                if size > self.limits.control_bytes {
                    return Err(Error::Capacity);
                }
                if size > u16::MAX as usize - wire::LINK_BYTES - 1 {
                    return Err(Error::TooLarge);
                }
                names
                    .try_reserve(size - names.len())
                    .map_err(|_| Error::Capacity)?;
                prefixes.try_reserve(1).map_err(|_| Error::Capacity)?;
                if !names.is_empty() {
                    names.push(b',')
                }
                names.extend_from_slice(prefix);
                prefixes.push(prefix);
            }
        }
        let held = p.map_or(0, |p| p.inbound_used.saturating_sub(p.inbound_released));
        let loss = p.map_or(0, |p| {
            i128::from(p.loss_anchor_sent) - i128::from(p.inbound_used)
        });
        frames.push(Response::Link(wire::Link {
            target: target.0,
            confirmed,
            route,
            distance,
            queues,
            core_receive_window: p.map_or(Ok(0), |p| {
                i32::try_from(p.core_window).map_err(|_| Error::Overflow)
            })?,
            stalled: p.map_or(Ok(0), |p| {
                u32::try_from(
                    p.received
                        .iter()
                        .filter(|r| p.core_window <= 0 && !r.capacity_users.is_empty())
                        .count(),
                )
                .map_err(|_| Error::Overflow)
            })?,
            pending: u32::try_from(
                self.jobs
                    .iter()
                    .filter(|j| Some(j.peer_slot) == slot && !j.traffic.is_control())
                    .count(),
            )
            .map_err(|_| Error::Overflow)?,
            flow_retransmissions: 0,
            available_window: p.map_or(0, |_| p2p::DEFAULT_WINDOW),
            incoming_ram: held,
            incoming_window: p.map_or(0, |p| p.monitor_incoming_window),
            incoming_used: p.map_or(0, |p| p.inbound_used),
            incoming_loss: i64::try_from(loss).map_err(|_| Error::Overflow)?,
            outbound_window: p.map_or(0, |p| p.outbound_window),
            outbound_used: p.map_or(0, |p| p.outbound_used),
            flow_rtt: u64::MAX,
            other_rtt: p.map_or(u64::MAX, |p| p.remote_burst_rtt),
            last_flow_transmission: p.map_or(0, |p| p.monitor_last_flow),
            communicators: &names,
        }))
    }
}

enum ObservedPath {
    Direct { peer: PeerId, confirmed: bool },
    DistanceVector(DvLink),
}
