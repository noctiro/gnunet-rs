//! Bounded accepted MQ owner and original verification/persistence composition.
use crate::{Inventory, inventory::Planned, verification};
use gnunet_resources::PackedSlot;
use gnunet_revocation::{Certificate, RevocationConfig, ipc};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection},
    clock::{ClockSubscription, Deadline},
    framing::{Accounting, Budget, Class, Framed, Limits as FrameLimits, ReadStep},
    service::{Listener, PeerAddress, ShutdownMode},
};
use gnunet_snapshot_host::{
    Namespace,
    backend::{Exposure, Loaded, Store},
    worker::{self, Worker as Storage},
};
use gnunet_types::Error as Fault;
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    path::Path,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
mod metrics;
mod network;
mod peers;
mod recovery;
#[cfg(test)]
mod tests;
mod types;
pub use metrics::{Metric, Metrics};
pub use network::{Instances, NetworkEvent, Sources};
use peers::Peers;
pub(crate) use recovery::Recovered;
pub use types::*;
#[derive(Clone)]
enum Origin<'id> {
    App {
        client: Client,
        request: u64,
    },
    Core {
        epoch: gnunet_core_client_host::ConnectionEpoch<'id>,
        peer: [u8; 32],
    },
    Union {
        epoch: gnunet_setu_client_host::Epoch<'id>,
        operation: gnunet_setu_client_host::Operation<'id>,
        serial: u64,
    },
}
struct Candidate<'id> {
    certificate: Certificate,
    origin: Origin<'id>,
    bound: Bound,
}
#[derive(Clone, Copy)]
struct Bound {
    until: u64,
    hard: Instant,
}
#[derive(Clone, Copy)]
struct Write {
    client: u64,
    request: u64,
    response: ipc::Response,
}
struct Checking<'id> {
    job: verification::Job,
    retired: bool,
    origin: Origin<'id>,
    bound: Bound,
}
struct Storing<'id> {
    job: worker::Job,
    origin: Origin<'id>,
    planned: Planned,
    bound: Bound,
}
/// Real accepted IPC service. Explicit recovery/start may create exactly one
/// verifier and one snapshot worker; poll creates no hidden task or Resolver.
pub struct Server<'id> {
    inventory: Inventory,
    policy: RevocationConfig,
    limits: Limits,
    ports: Ports,
    network: network::Network<'id>,
    storage: Storage,
    verifier: verification::Worker,
    checking: Option<Checking<'id>>,
    storing: Option<Storing<'id>>,
    peers: Peers,
    candidates: VecDeque<Candidate<'id>>,
    domain: Rc<Domain>,
    next_client: u64,
    accept: AcceptState,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    alarm: Option<(u64, Pin<Box<Deadline>>)>,
    native: Pin<Box<Sleep>>,
    tick: Instant,
    turn: u8,
    accept_first: bool,
    network_first: bool,
    stopping: Option<ShutdownMode>,
    failure: Option<Error>,
    network_failure: Option<Error>,
    report: Report,
    yield_due: bool,
}
fn plus(at: Instant, d: Duration) -> Result<Instant, Error> {
    at.checked_add(d).ok_or_else(|| Fault::Overflow.into())
}
fn bound(now: u64, d: Duration) -> Result<Bound, Error> {
    Ok(Bound {
        until: now
            .checked_add(u64::try_from(d.as_micros()).map_err(|_| Fault::Overflow)?)
            .filter(|n| *n != u64::MAX)
            .ok_or(Fault::Overflow)?,
        hard: plus(Instant::now(), d)?,
    })
}
fn frame_limits(limits: Limits) -> FrameLimits {
    FrameLimits {
        frame_bytes: ipc::REVOKE_BYTES,
        ordinary: Budget {
            frames: 1,
            bytes: ipc::RESPONSE_BYTES,
        },
        reserved: Budget::default(),
        accounting: Accounting::Retained,
        io_slice_bytes: limits.io_slice_bytes,
    }
}
impl<'id> Server<'id> {
    /// Open the marked REVOCATION store and start this service's recovery path.
    /// The parent must already exist. The caller owns listeners and native
    /// identity, and selects the original CORE and SETU sources explicitly.
    pub fn open(
        directory: &Path,
        instances: Instances<'id>,
        sources: Sources,
        policy: RevocationConfig,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Error> {
        let recovered = Recovered::open(directory, policy, limits)?;
        Self::start(recovered, instances, sources, ports)
    }

    /// Actual marked namespace recovery and explicit owned worker start. All
    /// inputs are caller-owned; old C/unmarked DB files are never opened here.
    /// Apply UID/GID before invoking. Construction grants no network readiness.
    pub fn recover(
        store: Store,
        loaded: Loaded,
        instances: Instances<'id>,
        sources: Sources,
        policy: RevocationConfig,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Error> {
        let recovered = Recovered::from_store(store, loaded, policy, limits)?;
        Self::start(recovered, instances, sources, ports)
    }

    pub(crate) fn start(
        recovered: Recovered,
        instances: Instances<'id>,
        sources: Sources,
        ports: Ports,
    ) -> Result<Self, Error> {
        let Recovered {
            store,
            inventory,
            policy,
            limits,
        } = recovered;
        let order = sources.core_order;
        let network = network::Network::new(instances, sources, limits, order)?;
        if !std::sync::Arc::ptr_eq(&ports.clock, &network.clock()) {
            return Err(Fault::Conflict.into());
        }
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
        let sample = ports.clock.sample().map_err(Error::Clock)?;
        let peers = Peers::new(limits.clients)?;
        let storage = Storage::start(store)?;
        let verifier = verification::Worker::start(ports.clock.clone(), policy)?;
        let tick = plus(Instant::now(), limits.tick)?;
        Ok(Self {
            inventory,
            policy,
            limits,
            ports,
            network,
            storage,
            verifier,
            checking: None,
            storing: None,
            peers,
            candidates: VecDeque::new(),
            domain: Rc::new(Domain),
            next_client: 0,
            accept: AcceptState::default(),
            subscription,
            revision: sample.revision,
            alarm: None,
            native: Box::pin(tokio::time::sleep_until(tick)),
            tick,
            turn: 0,
            accept_first: false,
            network_first: false,
            stopping: None,
            failure: None,
            network_failure: None,
            report: Report::default(),
            yield_due: false,
        })
    }
    /// Actual committed permanent inventory, not pending verification/admission.
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }
    /// Original actual CORE/SETU callbacks for the official statistics owner.
    /// Snapshotting admits no work and confers no remote/durable receipt.
    pub fn metrics(&self) -> Metrics {
        self.network.metrics()
    }
    /// Actual original source/worker counters.
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Actual AcceptedConnection goes through canonical TCP ACL/kernel UID policy
    /// before frame/pool admission. No source is retagged by descriptor reuse.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Option<Client>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(
                gnunet_service_runtime::accepted::SocketEvent::Diagnostic(diagnostic),
            ))
        }
        let allowed = match address {
            PeerAddress::Tcp(p) => self.ports.options.access.allows(p.ip()),
            PeerAddress::Unix => self
                .ports
                .unix
                .admits(&connection, |event| observe(Event::Socket(event))),
        };
        if !allowed || self.stopping.is_some() {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if self.peers.is_full() {
            drop(connection);
            observe(Event::Capacity);
            return Ok(None);
        }
        let now = match self.ports.clock.sample() {
            Ok(sample) => sample.now.as_micros(),
            Err(error) => {
                drop(connection);
                self.abort(CloseCause::Clock, observe);
                return Err(Error::Clock(error));
            }
        };
        let first_bound = bound(now, self.limits.first_input)?;
        let serial = self.next_client.checked_add(1).ok_or(Fault::Overflow)?;
        let io = Framed::new(connection, frame_limits(self.limits))?;
        let slot = match self.peers.insert(serial, io, first_bound) {
            Ok(slot) => slot,
            Err(Fault::Capacity) => {
                observe(Event::Capacity);
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        let client = self.client(slot, serial);
        self.next_client = serial;
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client.clone()));
        Ok(Some(client))
    }
    fn client(&self, slot: PackedSlot, serial: u64) -> Client {
        Client {
            domain: self.domain.clone(),
            serial,
            slot,
        }
    }
    fn client_slot(&self, client: &Client) -> Option<PackedSlot> {
        (Rc::ptr_eq(&self.domain, &client.domain)
            && self
                .peers
                .get(client.slot)
                .is_some_and(|p| p.serial == client.serial))
        .then_some(client.slot)
    }
    fn close_slot(
        &mut self,
        slot: PackedSlot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event<'id>),
    ) {
        if let Some(mut peer) = self.peers.remove(slot) {
            peer.io.retire();
            self.accept.client_closed();
            let client = self.client(slot, peer.serial);
            if let Some(checking) = &mut self.checking
                && matches!(&checking.origin, Origin::App { client: owner, .. } if owner == &client)
            {
                checking.retired = true;
                let _canceled = self.verifier.cancel(&checking.job);
            }
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed(client, cause));
        }
    }
    /// Close only this original accepted MQ, independent of all clock ports.
    pub fn close_client(
        &mut self,
        client: &Client,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let slot = self.client_slot(client).ok_or(Fault::Stale)?;
        self.close_slot(slot, CloseCause::Shutdown, observe);
        Ok(())
    }
    fn queue_response(
        &mut self,
        client: &Client,
        request: u64,
        response: ipc::Response,
        now: Option<u64>,
    ) -> Result<(), Error> {
        let Some(slot) = self.client_slot(client) else {
            return Ok(());
        };
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        if peer.busy.is_some_and(|old| old != request) {
            return Err(Fault::Stale.into());
        }
        let output = bound(now.ok_or(Fault::NotReady)?, self.limits.output_lifetime)?;
        peer.io.send_queue().enqueue_encoded(
            ipc::RESPONSE_BYTES,
            Write {
                client: client.serial,
                request,
                response,
            },
            Class::Ordinary,
            |bytes| response.encode(bytes),
        )?;
        peer.busy = None;
        self.peers.set_output(slot, Some(output))?;
        self.peers.schedule(slot);
        Ok(())
    }
    fn reply_origin(
        &mut self,
        origin: &Origin<'id>,
        response: ipc::Response,
        now: Option<u64>,
    ) -> Result<(), Error> {
        if let Origin::App { client, request } = origin {
            self.queue_response(client, *request, response, now)?
        }
        Ok(())
    }
    fn invalid_origin(
        &mut self,
        origin: &Origin<'id>,
        cause: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) {
        if let Origin::App { client, .. } = origin
            && let Some(slot) = self.client_slot(client)
        {
            self.close_slot(slot, CloseCause::Protocol(cause), observe)
        }
    }
    fn can_verify(&self) -> bool {
        self.checking.is_none()
            && self.storing.is_none()
            && self.verifier.available()
            && !self.inventory.is_blocked()
    }
    fn admit_check(
        &mut self,
        candidate: Candidate<'id>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if !self.can_verify() {
            return Ok(false);
        }
        let Candidate {
            certificate,
            origin,
            bound,
        } = candidate;
        let job = self
            .verifier
            .submit(certificate, bound.until, bound.hard)
            .map_err(|r| Error::Fault(r.reason))?;
        self.report.verification_jobs = self.report.verification_jobs.saturating_add(1);
        observe(Event::VerificationQueued(job.clone()));
        observe(Event::Input(match &origin {
            Origin::App { client, request } => InputSource::Application(client.clone(), *request),
            Origin::Core { epoch, peer } => InputSource::Core(*epoch, *peer),
            Origin::Union {
                epoch,
                operation,
                serial,
            } => InputSource::Union(*epoch, *operation, *serial),
        }));
        self.checking = Some(Checking {
            job,
            retired: false,
            origin,
            bound,
        });
        self.network_first = !self.network_first;
        Ok(true)
    }
    fn admit_network(
        &mut self,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.stopping.is_some() || !self.can_verify() {
            return Ok(false);
        }
        while let Some(candidate) = self.candidates.pop_front() {
            if Instant::now() >= candidate.bound.hard || now >= candidate.bound.until {
                continue;
            }
            if self
                .inventory
                .revoked(candidate.certificate.proof()?.public()?)
            {
                continue;
            }
            return self.admit_check(candidate, observe);
        }
        Ok(false)
    }
    fn complete_check(
        &mut self,
        completion: verification::Completion,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let checking = self.checking.take().ok_or(Fault::Stale)?;
        let (job, outcome) = completion.into_parts();
        if job != checking.job {
            return Err(Fault::Stale.into());
        }
        if let Origin::App { client, .. } = &checking.origin
            && self.client_slot(client).is_none()
        {
            return Ok(());
        }
        match outcome {
            verification::Outcome::Checked(checked) => {
                observe(Event::Checked(job));
                if self
                    .inventory
                    .revoked(checked.certificate().proof()?.public()?)
                {
                    return self.reply_origin(
                        &checking.origin,
                        ipc::Response::Revoke(0),
                        Some(now),
                    );
                }
                if Instant::now() >= checking.bound.hard || now >= checking.bound.until {
                    self.invalid_origin(&checking.origin, Fault::Deadline, observe);
                    return Ok(());
                }
                let (body, planned) = match self.inventory.plan(*checked, self.policy, now) {
                    Ok(plan) => plan,
                    Err(Fault::Capacity) => {
                        self.reply_origin(&checking.origin, ipc::Response::Revoke(1), Some(now))?;
                        observe(Event::Capacity);
                        return Ok(());
                    }
                    Err(e) => {
                        self.invalid_origin(&checking.origin, e, observe);
                        return Ok(());
                    }
                };
                let job = self
                    .storage
                    .submit(self.inventory.generation(), body)
                    .map_err(|(e, _)| Error::Fault(e))?;
                observe(Event::StoreQueued(job.clone()));
                self.storing = Some(Storing {
                    job,
                    origin: checking.origin,
                    planned,
                    bound: checking.bound,
                });
            }
            verification::Outcome::Clock(e) => return Err(Error::Clock(e)),
            verification::Outcome::Fault(e) => self.invalid_origin(&checking.origin, e, observe),
            verification::Outcome::Invalid => {
                self.invalid_origin(&checking.origin, Fault::Authentication, observe)
            }
            verification::Outcome::Deadline | verification::Outcome::Cancelled => {
                self.invalid_origin(&checking.origin, Fault::Deadline, observe)
            }
        }
        Ok(())
    }
    fn complete_store(
        &mut self,
        completion: worker::Completion,
        now: Option<u64>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let pending = self.storing.take().ok_or(Fault::Stale)?;
        let (job, result) = completion.into_parts();
        let outcome = if job != pending.job || job.namespace() != Namespace::Revocation {
            Err(Fault::OutcomeUnknown.into())
        } else {
            result.map_err(Error::Storage).and_then(|committed| {
                self.inventory.publish(pending.planned, committed)?;
                Ok(committed.generation())
            })
        };
        match outcome {
            Ok(generation) => {
                self.report.commits = self.report.commits.saturating_add(1);
                observe(Event::Committed(generation));
                self.reply_origin(&pending.origin, ipc::Response::Revoke(0), now)?;
            }
            Err(error) => {
                let unknown = match &error {
                    Error::Storage(failure) => failure.exposure == Exposure::Unknown,
                    _ => true,
                };
                self.inventory.fence();
                self.request_shutdown(ShutdownMode::Soft, observe);
                self.storage.request_stop();
                if self.failure.is_none() {
                    self.failure = Some(error);
                }
                let reply = if unknown {
                    self.close_all_with(CloseCause::StorageUnknown, observe);
                    Ok(())
                } else {
                    self.reply_origin(&pending.origin, ipc::Response::Revoke(1), now)
                };
                if let Err(e) = self.network.close(observe)
                    && self.network_failure.is_none()
                {
                    self.network_failure = Some(e)
                }
                reply?;
            }
        }
        Ok(())
    }
    fn service_input(
        &mut self,
        slot: PackedSlot,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let peer = self.peers.get(slot).ok_or(Fault::Stale)?;
        if peer.busy.is_some() || peer.io.queued_frames() != 0 || self.stopping.is_some() {
            return Ok(false);
        }
        let Some(frame) = peer.io.frame() else {
            return Ok(false);
        };
        let request = match ipc::Request::decode(frame) {
            Ok(request) => request,
            Err(e) => {
                self.close_slot(slot, CloseCause::Protocol(e), observe);
                return Ok(true);
            }
        };
        let order = peer.next_request.checked_add(1).ok_or(Fault::Overflow)?;
        let immediate = match request {
            ipc::Request::Query(public) => Some(ipc::Response::Query(u32::from(
                !self.inventory.revoked(public),
            ))),
            ipc::Request::Revoke(proof) if self.inventory.revoked(proof.public()?) => {
                Some(ipc::Response::Revoke(0))
            }
            _ => None,
        };
        if let Some(response) = immediate {
            let client = self.client(slot, peer.serial);
            peer.io
                .capacity(ipc::RESPONSE_BYTES, Class::Ordinary)
                .then_some(())
                .ok_or(Fault::Capacity)?;
            self.queue_response(&client, order, response, Some(now))?;
            let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
            peer.next_request = order;
            self.peers.release_input(slot)?;
            return Ok(true);
        }
        if !self.can_verify() {
            self.peers.wait_for_verifier(slot);
            return Ok(false);
        }
        let ipc::Request::Revoke(proof) = request else {
            return Err(Fault::Malformed.into());
        };
        let certificate = Certificate::copy(proof);
        let candidate = Candidate {
            certificate,
            origin: Origin::App {
                client: self.client(slot, peer.serial),
                request: order,
            },
            bound: peer.input_bound()?,
        };
        if self.admit_check(candidate, observe)? {
            let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
            peer.next_request = order;
            peer.busy = Some(order);
            self.peers.release_input(slot)?;
            return Ok(true);
        }
        Ok(false)
    }
    fn peer_io(
        &mut self,
        slot: PackedSlot,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        if self.stopping.is_some() && peer.busy.is_none() && peer.io.queued_frames() == 0 {
            self.close_slot(slot, CloseCause::Shutdown, observe);
            return Ok(true);
        }
        if peer.io.queued_frames() != 0 {
            match peer.io.poll_write(cx) {
                Poll::Ready(Ok(write)) => {
                    if write.origin.client != peer.serial {
                        return Err(Fault::Stale.into());
                    }
                    if write.complete {
                        self.peers.set_output(slot, None)?;
                        self.report.replies = self.report.replies.saturating_add(1);
                        observe(Event::Written(
                            self.client(slot, write.origin.client),
                            write.origin.request,
                            write.origin.response,
                        ))
                    }
                    return Ok(true);
                }
                Poll::Ready(Err(e)) => {
                    self.close_slot(slot, CloseCause::Io(e), observe);
                    return Ok(true);
                }
                Poll::Pending => {}
            }
        }
        if peer.io.frame().is_none() && self.stopping.is_none() {
            match peer.io.poll_read(cx) {
                Poll::Ready(Ok(ReadStep::Eof)) => {
                    self.close_slot(slot, CloseCause::Eof, observe);
                    return Ok(true);
                }
                Poll::Ready(Err(e)) => {
                    self.close_slot(slot, CloseCause::Io(e), observe);
                    return Ok(true);
                }
                Poll::Ready(Ok(ReadStep::Progress { complete, .. })) => {
                    self.peers
                        .received(slot, complete, now, self.limits.operation_lifetime)?;
                    return Ok(true);
                }
                Poll::Pending => {}
            }
        }
        self.service_input(slot, now, observe)
    }
    fn close_all_with(&mut self, cause: CloseCause, observe: &mut impl FnMut(Event<'id>)) {
        while let Some(slot) = self.peers.last_slot() {
            self.close_slot(
                slot,
                match cause {
                    CloseCause::StorageUnknown => CloseCause::StorageUnknown,
                    CloseCause::Clock => CloseCause::Clock,
                    _ => CloseCause::Shutdown,
                },
                observe,
            )
        }
    }
    /// Physical application close independent of clock; admitted storage is still
    /// retained and later drained by shutdown, never secretly rolled back.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event<'id>)) {
        self.abort(CloseCause::Shutdown, observe)
    }
    fn abort(&mut self, cause: CloseCause, observe: &mut impl FnMut(Event<'id>)) {
        self.stopping = Some(ShutdownMode::Immediate);
        self.close_all_with(cause, observe);
        if let Err(e) = self.network.close(observe)
            && self.network_failure.is_none()
        {
            self.network_failure = Some(e)
        }
        self.candidates = VecDeque::new();
        self.verifier.request_stop();
        self.storage.request_stop();
    }
    /// Stop acceptance. Soft mode drains original work/output under their fixed
    /// bounds; Immediate closes MQs and requests between-step verifier cancel.
    pub fn request_shutdown(&mut self, mode: ShutdownMode, observe: &mut impl FnMut(Event<'id>)) {
        if mode == ShutdownMode::Immediate {
            self.close_all(observe);
        } else if self.stopping.is_none() {
            self.stopping = Some(mode);
            self.peers.schedule_all();
        }
    }
    fn native_expiry(
        &mut self,
        now: Option<u64>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let at = Instant::now();
        let expired = |b: Bound| at >= b.hard || now.is_some_and(|now| now >= b.until);
        while let Some((_, slot)) = self.peers.native_due().filter(|(due, _)| at >= *due) {
            self.close_slot(slot, CloseCause::Deadline, observe);
        }
        if let Some(now) = now {
            while let Some((_, slot)) = self.peers.logical_due().filter(|(due, _)| now >= *due) {
                self.close_slot(slot, CloseCause::Deadline, observe);
            }
        }
        let expired_check = self
            .checking
            .as_ref()
            .filter(|c| !c.retired && expired(c.bound))
            .map(|c| (c.job.clone(), c.origin.clone()));
        if let Some((job, origin)) = expired_check {
            if let Some(check) = &mut self.checking {
                check.retired = true;
            }
            let _cancel = self.verifier.cancel(&job);
            if let Origin::App { client, .. } = origin
                && let Some(slot) = self.client_slot(&client)
            {
                self.close_slot(slot, CloseCause::Deadline, observe)
            }
        }
        let expired_store =
            self.storing
                .as_ref()
                .filter(|s| expired(s.bound))
                .and_then(|s| match &s.origin {
                    Origin::App { client, .. } => self.client_slot(client),
                    _ => None,
                });
        if let Some(slot) = expired_store {
            self.close_slot(slot, CloseCause::Deadline, observe)
        }
        self.network.expire_native(observe)
    }
    fn target(&self) -> Option<u64> {
        self.peers
            .logical_due()
            .map(|(due, _)| due)
            .into_iter()
            .chain(
                self.checking
                    .as_ref()
                    .filter(|c| !c.retired)
                    .map(|c| c.bound.until),
            )
            .chain(self.store_bound().map(|b| b.until))
            .min()
    }
    fn native_target(&self) -> Instant {
        self.peers
            .native_due()
            .map(|(due, _)| due)
            .into_iter()
            .chain(
                self.checking
                    .as_ref()
                    .filter(|c| !c.retired)
                    .map(|c| c.bound.hard),
            )
            .chain(self.store_bound().map(|b| b.hard))
            .chain(self.network.next_native())
            .fold(self.tick, Instant::min)
    }
    fn store_bound(&self) -> Option<Bound> {
        let storing = self.storing.as_ref()?;
        let Origin::App { client, .. } = &storing.origin else {
            return None;
        };
        self.client_slot(client).map(|_| storing.bound)
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        self.native_expiry(None, observe)?;
        let target = self.native_target();
        let at = wait.map_or(target, |wait| wait.min(target));
        self.native.as_mut().reset(at);
        if self.native.as_mut().poll(cx).is_ready() {
            self.tick = plus(Instant::now(), self.limits.tick)?;
            self.native_expiry(None, observe)?;
        }
        let subscription = self.subscription.poll_changed(cx, self.revision);
        if let Poll::Ready(Err(e)) = subscription {
            return Poll::Ready(Err(Error::Clock(e)));
        }
        let sample = self.ports.clock.sample().map_err(Error::Clock)?;
        self.revision = sample.revision;
        let now = sample.now.as_micros();
        self.native_expiry(Some(now), observe)?;
        if wait.is_some_and(|at| Instant::now() >= at) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if let Poll::Ready(changed) = self.subscription.poll_changed(cx, sample.revision) {
            changed.map_err(Error::Clock)?;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let target = self.target();
        if self.alarm.as_ref().map(|(at, _)| *at) != target {
            self.alarm = if let Some(at) = target {
                let deadline = Deadline::at(
                    self.ports.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(at),
                )
                .map_err(Error::Clock)?;
                Some((at, Box::pin(deadline)))
            } else {
                None
            };
        }
        if let Some((_, alarm)) = &mut self.alarm {
            match alarm.as_mut().poll(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Clock(e))),
                Poll::Ready(Ok(())) => {
                    self.alarm = None;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Pending => {}
            }
        }
        if wait.is_some_and(|at| Instant::now() >= at) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match self.storage.poll(cx) {
            Poll::Ready(Ok(Some(completion))) => {
                self.complete_store(completion, Some(now), observe)?;
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(None)) if self.stopping.is_none() => {
                return Poll::Ready(Err(Fault::Closed.into()));
            }
            _ => {}
        }
        match self.verifier.poll(cx) {
            Poll::Ready(Ok(Some(completion))) => {
                self.complete_check(completion, now, observe)?;
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(None)) if self.stopping.is_none() => {
                return Poll::Ready(Err(Fault::Closed.into()));
            }
            _ => {}
        }
        if self.stopping.is_some()
            && self.peers.is_empty()
            && self.checking.is_none()
            && self.storing.is_none()
        {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if self.stopping.is_none() && self.network_first && self.admit_network(now, observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        for offset in 0..3 {
            let direction = (self.turn + offset) % 3;
            let activity = match direction {
                0 => self.poll_network(cx, now, wait, observe)?,
                1 => self.poll_peers(cx, now, observe)?,
                _ => self.poll_accept(cx, listeners, observe)?,
            };
            if activity {
                self.turn = (direction + 1) % 3;
                return Poll::Ready(Ok(Progress::Activity));
            }
        }
        if self.stopping.is_none() && self.admit_network(now, observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        Poll::Pending
    }
    fn poll_network(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.stopping.is_some() {
            return Ok(false);
        }
        if let Poll::Ready(result) = self.network.poll(cx, &self.inventory, now, wait, observe) {
            if let Some(input) = result? {
                let queued = self.candidates.len();
                let limit = self.limits.network_inputs;
                if queued < limit
                    && (queued < self.candidates.capacity()
                        || self
                            .candidates
                            .try_reserve_exact(queued.max(1).min(limit - queued))
                            .is_ok())
                {
                    self.candidates.push_back(Candidate {
                        certificate: input.certificate,
                        origin: input.origin,
                        bound: bound(now, self.limits.operation_lifetime)?,
                    });
                } else {
                    self.report.network_capacity_drops =
                        self.report.network_capacity_drops.saturating_add(1);
                    observe(Event::Capacity)
                }
            }
            return Ok(true);
        }
        Ok(false)
    }
    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.stopping.is_none() && self.can_verify() {
            self.peers.resume_waiter();
        }
        if self.peers.begin(cx.waker()) {
            while let Some((slot, wake)) = self.peers.next_ready() {
                if self.peer_io(slot, &mut Context::from_waker(&wake), now, observe)? {
                    self.peers.schedule(slot);
                    return Ok(true);
                }
            }
            if self.peers.has_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Ok(false)
    }
    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if self.stopping.is_some() || !self.accept.ready() || self.peers.is_full() {
            return Ok(false);
        }
        for offset in 0..listeners.len() {
            let index = (usize::from(self.accept_first) + offset) % listeners.len();
            match listeners[index].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => {
                    observe(Event::Socket(self.accept.failed(e)));
                    return Ok(true);
                }
                Poll::Ready(Ok(accepted)) => {
                    self.admit(accepted, observe)?;
                    self.accept_first = !self.accept_first;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    /// One bounded step. Any original error closes all actual MQ/provider owners
    /// before returning; storage jobs remain owned for actual shutdown receipts.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let result = self.poll_inner(cx, listeners, wait, observe);
        match &result {
            Poll::Ready(Err(Error::Clock(_))) => self.abort(CloseCause::Clock, observe),
            Poll::Ready(Err(_)) => self.close_all(observe),
            Poll::Ready(Ok(Progress::Activity)) => self.yield_due = true,
            _ => {}
        }
        result
    }
    /// Canceling this future preserves original RX/TX, work, source and deadlines.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        mut observe: impl FnMut(Event<'id>),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, wait, &mut observe)).await
    }
    /// Physically stop all original sources, then consume actual verification and
    /// durable-store outcomes and join their exact original threads.
    pub async fn shutdown(&mut self, mut observe: impl FnMut(Event<'id>)) -> Shutdown {
        self.close_all(&mut observe);
        let verification = self.verifier.shutdown(|_| {}).await;
        self.checking = None;
        let mut completion = None;
        let storage = self.storage.shutdown(|c| completion = Some(c)).await;
        if let Some(completion) = completion
            && let Err(e) = self.complete_store(completion, None, &mut observe)
            && self.failure.is_none()
        {
            self.failure = Some(e)
        }
        if self.storing.is_some() {
            self.inventory.fence();
            if self.failure.is_none() {
                self.failure = Some(Fault::OutcomeUnknown.into())
            }
        }
        let network = match self.network_failure.take() {
            Some(e) => Err(e),
            None => Ok(()),
        };
        Shutdown {
            report: self.report,
            failure: self.failure.take(),
            storage,
            verification,
            network,
        }
    }
}

impl Drop for Server<'_> {
    fn drop(&mut self) {
        self.peers.retire_sockets();
        let _network = self.network.close(&mut |_| {});
        self.verifier.request_stop();
        self.storage.request_stop();
    }
}
