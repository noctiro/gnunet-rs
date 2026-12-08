//! Independent native TRANSPORT composition. Authority comes from the original
//! PILS MQ; discovery, local whole writes and PEERSTORE results grant no keys or
//! durable-publication authority. No communicator/helper process is hidden here.
use crate::{
    Failure,
    address_cache::AddressCache,
    discovery,
    generation::{self, Reservations, retirement},
    hello::HelloSink,
    pils,
    publication::{self, HelloTask, Publications, SignTask, StoreTask},
    settings::Settings,
    time::{Bounds, Clock},
    writer::Writer,
};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::EddsaPublicKey;
use gnunet_nat_client_host as nat;
use gnunet_peerstore_client_host as ps;
use gnunet_pils::client::{self as pc, Identity, OperationId};
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};
use gnunet_transport::{
    Engine, PeerId, Signer, Times,
    signing::{ValidationId, ValidationMode, ValidationRequest},
};
use gnunet_transport_dv_bridge_host::{Actor, Bridge};
use gnunet_transport_ipc_host::{
    NativeTurn, NativeWork, Server, Step as NativeStep, TurnProgress, maintenance::Maintenance,
};
use gnunet_types::{Entropy, Error as Fault};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// Caller-owned independent native allocation brands. No brand is leaked or
/// reconstructed from a wire request number.
pub struct Instances<'id> {
    /// Actual PILS operation and MQ identity allocation domain.
    pub pils: &'id mut pc::Instance,
    /// Independent foreign-address cache client allocation domain.
    pub address_cache: &'id mut ps::Instance,
    /// Independent own-address public STORE allocation domain.
    pub publications: &'id mut ps::Instance,
    /// Independent actual HELLO-add client allocation domain.
    pub hello: &'id mut ps::Instance,
    /// Independent general address iterator allocation domain.
    pub queries: &'id mut ps::Instance,
    /// Caller-bounded per-peer HELLO monitor allocation domains.
    pub monitors: &'id mut [ps::Instance],
    /// Actual zero-binding NAT registration allocation domain.
    pub nat: &'id nat::Instance,
}
/// One coherent caller-snapshotted configuration, sharing the actual process
/// Resolver and the exact RuntimeClock Arc.
pub struct Sources {
    /// Actual external PILS source sharing the canonical process clock.
    pub pils: EndpointSource,
    /// Actual external PEERSTORE source for separate original client owners.
    pub peerstore: EndpointSource,
    /// Actual external NAT source for zero-binding registration.
    pub nat: EndpointSource,
}
/// Actual observable bounded steps. None is a remote-delivery/fsync assertion.
pub enum Event<'id> {
    /// Verified original PILS identity; local admission becomes available.
    Ready(Identity<'id>),
    /// A verified local peer change fenced admissions while the previous
    /// identity's operations settle.
    IdentityRetiring {
        /// Original active identity observation.
        previous: Identity<'id>,
        /// Latest real ordered announcement that triggered this retirement.
        observed: Identity<'id>,
    },
    /// New identity authority after all original debts settled.
    IdentityActivated {
        /// Current real PILS observation installed on the original Engine.
        identity: Identity<'id>,
        /// Checked local allocation sequence only; never a wire token.
        generation: u64,
    },
    /// The optional foreign-address cache stopped; live peer work continues.
    AddressCacheFailed(Failure),
    /// Exact retired foreign-address effect and actual service result or local retirement.
    AddressCacheWriteRetired(crate::address_cache::RetiredCacheWrite<'id>),
    /// Terminal result of an admitted stamp or range for a retired authority.
    ReservationRetired(retirement::ReservationOutcome<'id>),
    /// Original actual FLOW range outcome, retaining the genuine receipt.
    FlowRange(crate::sender::Outcome<'id>),
    /// Actual matching live DV reservation. Caller must still match its original
    /// independent Actor source/epoch and fixed scheduler request before use.
    DvRange {
        /// Original Engine-specific DV scope and admitted worker request.
        original: crate::sender::DvReservation<'id>,
        /// Exact matching durable interval for that original scope.
        actual: generation::CommittedRange,
    },
    /// Actual protocol/socket/timer step, including isolated input refusal.
    Transport(NativeStep),
    /// First unread original native retirement and bounded coalesced count.
    NativeRetired(gnunet_transport_ipc_host::NativeRetirement),
    /// Original external candidate-source facts, retaining their actual tokens.
    Discovery(discovery::Event<'id>),
    /// Original NAT REGISTER source facts. Written is only a local whole write.
    Nat(nat::Progress<'id>),
    /// Original purpose35 job failed without a synthetic signature.
    ValidationFailed {
        /// Original purpose35 Engine request, never a replacement request.
        original: ValidationId,
        /// Actual original provider refusal, expiry or source-loss outcome.
        reason: pils::Reason,
    },
    /// Actual failed own-address/FEED job; no missing signature is fabricated.
    PublicationFailed {
        /// Original own-publication or address-signing task.
        original: SignTask,
        /// Actual original provider refusal, expiry or source-loss outcome.
        reason: pils::Reason,
    },
    /// Original PILS job/source retirement, returned after physical close.
    PilsRetired(pils::Event<'id, SignTask>),
    /// Original publication STORE retirement, retaining actual exposure/code.
    PublicationRetired(crate::writer::Event<StoreTask>),
    /// Original HELLO helper completion/cancellation from explicit stop.
    HelloRetired(crate::hello::Finished<'id, HelloTask<'id>>),
    /// Exact local burst terminal fact; no remote reachability is inferred.
    Burst(gnunet_transport::burst::Outcome),
    /// Bounded native progress only.
    Activity,
}
/// Exact observed counter projection; absent C-internal events are not guessed.
#[derive(Clone, Copy, Default)]
pub struct Statistics {
    /// Failed admitted foreign-address STORE operations.
    pub foreign_address_failures: u64,
}
/// Actual current local public source for deferred purpose35 work. This owns
/// no signing key; the same Owner's real PILS effect path supplies signatures.
pub struct TransportSigner(EddsaPublicKey);
impl Signer for TransportSigner {
    fn identity(&self) -> PeerId {
        PeerId(*self.0.as_bytes())
    }
    fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Fault> {
        Err(Fault::NotReady)
    }
    fn validation_mode(&self) -> ValidationMode {
        ValidationMode::Deferred
    }
}
/// Native TRANSPORT ports borrowed from the standalone service.
pub type TransportTurn<'a, 'id, E> = NativeTurn<'a, TransportSigner, E, AddressCache<'id>>;

pub(crate) fn poll_native<E: Entropy>(
    cx: &mut Context<'_>,
    turn: TransportTurn<'_, '_, E>,
) -> Poll<Result<TurnProgress, Failure>> {
    turn.poll(cx)
        .map(|result| result.map(TurnProgress::Settled).map_err(Failure::from))
}

struct Validation<'id> {
    request: ValidationRequest,
    bounds: Bounds,
    operation: Option<OperationId<'id>>,
    signature: Option<[u8; 64]>,
    retiring: bool,
}
struct Rotation<'id> {
    next: Identity<'id>,
    outputs_drained: bool,
    deadline: Pin<Box<Sleep>>,
}
/// Caller-driven real owners. The storage worker is passed by its real owner;
/// canceling a poll never discards its original actual completion.
pub struct Owner<'id, E: Entropy> {
    pils: pils::Pils<'id, SignTask>,
    address_cache: AddressCache<'id>,
    writer: Writer<'id, StoreTask>,
    hello: HelloSink<'id, HelloTask<'id>>,
    discovery: discovery::Provider<'id>,
    nat: nat::Registration<'id>,
    server: Option<Server>,
    burst: crate::burst::Port,
    burst_policy: gnunet_transport::burst::Policy,
    publications: Option<Publications<'id>>,
    sender: crate::sender::Sender<'id>,
    dv_range: Option<crate::sender::DvReservation<'id>>,
    dv_scope: Option<crate::sender::DvScope<'id>>,
    sender_horizon: Duration,
    identity: Option<Identity<'id>>,
    validations: Vec<Validation<'id>>,
    clock: Clock,
    entropy: E,
    core_limits: gnunet_transport::Limits,
    native_limits: gnunet_transport_ipc_host::NativeLimits,
    pending_bytes: usize,
    tolerant: bool,
    publication_limits: publication::Limits,
    operation: Duration,
    maintenance: Maintenance,
    stopped: bool,
    rotation: Option<Rotation<'id>>,
    reservation_drain: Option<retirement::Drain<'id>>,
    identity_generation: u64,
    restart_native: bool,
}
impl<'id, E: Entropy> Owner<'id, E> {
    /// Reserve real native/core state only. This does not create a key, load a
    /// keyfile, start communicators or grant a default peer identity.
    pub fn new(
        instances: Instances<'id>,
        sources: Sources,
        mut clock: Clock,
        settings: &Settings,
        entropy: E,
    ) -> Result<Self, Failure> {
        if settings.discovery.signature_profile != settings.profile.hello()
            || settings.publication.signature_profile != settings.profile.hello()
        {
            return Err(Fault::Conflict.into());
        }
        for source in [&sources.pils, &sources.peerstore, &sources.nat] {
            if !Arc::ptr_eq(&source.clock(), &clock.source()) {
                return Err(Fault::InvalidInput.into());
            }
        }
        let now = clock.sample()?.absolute().as_micros();
        let nat_profile = nat::native_profile()?;
        let session = Bounds::after(now, settings.native.lifetime)?;
        let send = Bounds::after(now, settings.operation)?;
        let nat = nat::Registration::new(
            instances.nat,
            sources.nat,
            nat::RegistrationRequest {
                flags: 0,
                protocol: 0,
                section: b"transport",
                addresses: nat::ipc::Addresses::decode(&[], 0, nat_profile)?,
            },
            nat::Profiles::same(nat_profile),
            nat::Deadlines {
                send_until: send.expires,
                first_input_until: None,
                until: session.expires,
            },
            nat::Limits::default(),
        )?;
        let pils = pils::Pils::new(
            instances.pils,
            sources.pils,
            settings.profile,
            settings.publication.hello,
            settings.pils,
        )?;
        let address_cache = AddressCache::new(
            instances.address_cache,
            sources.peerstore.duplicate()?,
            clock.clone(),
            settings.address_cache,
        )?;
        let writer = Writer::new(
            instances.publications,
            sources.peerstore.duplicate()?,
            settings.peerstore,
            settings.native.lifetime,
            settings.address_cache.initial,
            settings.native.input,
        )?;
        let hello = HelloSink::new(
            instances.hello,
            sources.peerstore.duplicate()?,
            settings.peerstore,
            |_| {},
        )?;
        let discovery = discovery::Provider::new(
            instances.queries,
            instances.monitors,
            sources.peerstore,
            clock.clone(),
            settings.peerstore,
            settings.discovery,
        )?;
        validate_array_capacity::<Validation<'id>>(settings.core.control_messages)?;
        Ok(Self {
            pils,
            address_cache,
            writer,
            hello,
            discovery,
            nat,
            server: None,
            burst: crate::burst::Port::default(),
            burst_policy: settings.burst,
            publications: None,
            sender: crate::sender::Sender::new(settings.sender_monotime_horizon),
            dv_range: None,
            dv_scope: None,
            sender_horizon: settings.sender_monotime_horizon,
            identity: None,
            validations: Vec::new(),
            clock,
            entropy,
            core_limits: settings.core,
            native_limits: settings.native,
            pending_bytes: settings.pending_bytes,
            tolerant: settings.options.tolerant,
            publication_limits: settings.publication,
            operation: settings.operation,
            maintenance: Maintenance::new(settings.tick)?,
            stopped: false,
            rotation: None,
            reservation_drain: None,
            identity_generation: 0,
            restart_native: false,
        })
    }
    /// Admission is possible only after a real original-source public identity.
    pub fn ready(&self) -> bool {
        !self.stopped && self.rotation.is_none() && self.server.is_some()
    }
    /// Current active original PILS observation for DV range admission/use.
    /// A different Actor PILS source must be independently checked by its owner;
    /// equal peer bytes never equate their native epochs or operation ledgers.
    pub fn dv_identity(&self) -> Option<Identity<'id>> {
        if self.stopped || self.rotation.is_some() || self.server.is_none() || !self.pils.reusable()
        {
            None
        } else {
            self.identity
                .filter(|identity| self.pils.identity() == Some(*identity))
        }
    }
    /// Actual same-scope public source for original deferred purpose35 effects.
    /// No private key or synthetic signature is returned by this projection.
    pub fn dv_signer(&self, scope: &crate::sender::DvScope<'id>) -> Result<TransportSigner, Fault> {
        if self.dv_scope().as_ref() != Some(scope) {
            return Err(Fault::Stale);
        }
        Ok(TransportSigner(
            self.dv_identity().ok_or(Fault::NotReady)?.peer(),
        ))
    }
    /// Negative lifecycle fact for independent clock-free worker cleanup.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }
    /// Active identity scope, unique even when an earlier peer reappears on
    /// the same PILS connection. A scheduler matches the scope at admission,
    /// receipt and each use of an installed interval.
    pub fn dv_scope(&self) -> Option<crate::sender::DvScope<'id>> {
        self.dv_identity()?;
        self.dv_scope.clone()
    }
    /// Current native input boundary of this same active Engine allocation.
    /// The bootstrap retains its actual client and original bounds while a
    /// partial/held input is completed or physically retired by normal polling.
    pub fn dv_source_attach_ready(
        &self,
        scope: &crate::sender::DvScope<'id>,
    ) -> Result<bool, Fault> {
        if self.dv_scope().as_ref() != Some(scope) {
            return Err(Fault::Stale);
        }
        Ok(self
            .server
            .as_ref()
            .ok_or(Fault::NotReady)?
            .dv_source_attach_ready())
    }
    /// Exact original process clock shared by the native CLIENT sources.
    /// Cloning this port neither resamples time nor creates a new epoch.
    pub fn dv_clock(&self) -> Arc<dyn gnunet_service_runtime::clock::RuntimeClock> {
        self.clock.source()
    }
    /// Exact immutable native zero of this Engine's monotonic coordinate.
    /// Mapping an original job target never uses a fresh now+remaining TTL.
    pub fn dv_native_epoch(&self) -> Result<Instant, Fault> {
        self.clock.native_bound(gnunet_types::MonoInstant(0))
    }
    /// Actual current two-clock sample for this exact active Engine allocation.
    /// A retired scope cannot obtain a fresh operation sample through this port.
    pub fn dv_times(&mut self, scope: &crate::sender::DvScope<'id>) -> Result<Times, Fault> {
        if self.dv_scope().as_ref() != Some(scope) {
            return Err(Fault::Stale);
        }
        self.clock.sample()
    }
    /// Borrow only the exact original Server, including during retirement so
    /// the external actor can settle original native/FC debt and worker cleanup.
    /// This access creates no fresh scope, authentication or readiness fact.
    pub fn dv_server(&mut self, scope: &crate::sender::DvScope<'id>) -> Result<&mut Server, Fault> {
        if self.dv_scope.as_ref() != Some(scope) {
            return Err(Fault::Stale);
        }
        self.server.as_mut().ok_or(Fault::NotReady)
    }
    /// Poll the retiring scope's original server against its original output sink.
    pub(crate) fn poll_dv_detach<'source>(
        &mut self,
        cx: &mut Context<'_>,
        scope: &crate::sender::DvScope<'id>,
        bridge: &mut Bridge<'source>,
        actor: &Actor<'source, '_, '_, '_, '_>,
        hard: Instant,
    ) -> Poll<Result<(), Failure>> {
        if self.dv_scope.as_ref() != Some(scope) {
            return Poll::Ready(Err(Fault::Stale.into()));
        }
        let server = self.server.as_mut().ok_or(Fault::NotReady)?;
        bridge
            .poll_close(cx, server, actor, hard, &mut self.address_cache)
            .map_err(Into::into)
    }
    /// Admit an original DV range under this actual current service identity.
    /// The scheduler keeps its original independent Actor/source/budget binding.
    /// Busy returns without changing any target or admitting another worker job.
    pub fn request_dv_range(
        &mut self,
        reservations: &mut Reservations,
        scope: &crate::sender::DvScope<'id>,
        bounds: Bounds,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<generation::Request, Failure> {
        if self.dv_scope().as_ref() != Some(scope) {
            return Err(Fault::Stale.into());
        }
        if self.dv_range.is_some() {
            return Err(Fault::WouldBlock.into());
        }
        if Instant::now() >= bounds.hard {
            return Err(Fault::Deadline.into());
        }
        let times = match self.clock.sample() {
            Ok(times) => times,
            Err(error) => {
                let cleanup = self.stop(observe);
                return Err(Box::new(crate::Failures {
                    original: Some(Box::new(error)),
                    cleanup,
                }));
            }
        };
        if !bounds.live(times.absolute().as_micros())
            || self
                .dv_identity()
                .is_none_or(|identity| identity.expiration() <= times.absolute())
        {
            return Err(Fault::Deadline.into());
        }
        let request = reservations.request_range(
            generation::Purpose::Dv,
            times.absolute().as_micros(),
            self.sender_horizon,
            bounds.expires,
            bounds.hard,
        )?;
        self.dv_range = Some(crate::sender::DvReservation::admitted(
            scope.clone(),
            request.clone(),
        ));
        Ok(request)
    }
    fn take_original_reservation(
        &mut self,
        stamp: Option<retirement::RetiredStamp<'id>>,
    ) -> Result<Option<retirement::RetiredReservation<'id>>, Fault> {
        use retirement::RetiredReservation::{Range, Stamp};
        let flow = self.sender.retire();
        let dv = self.dv_range.take();
        match (stamp, flow, dv) {
            (Some(stamp), None, None) => Ok(Some(Stamp(stamp))),
            (None, Some(flow), None) => Ok(Some(Range(flow))),
            (None, None, Some(dv)) => Ok(Some(Range(retirement::RetiredRange::dv(dv)))),
            (None, None, None) => Ok(None),
            _ => Err(Fault::Stale),
        }
    }
    /// Current actual resource/protocol facts, never a completion assertion.
    pub fn snapshot(&self) -> Option<gnunet_transport::Snapshot> {
        self.server.as_ref().map(|s| s.engine().snapshot())
    }
    #[cfg(feature = "program")]
    pub(crate) fn listener_capacity(&self) -> (usize, bool) {
        let clients = self
            .server
            .as_ref()
            .map_or(0, |s| s.engine().client_count());
        (clients, clients < self.core_limits.clients)
    }
    /// Exact original counters, without claiming unexposed C internal events.
    pub fn statistics(&self) -> Statistics {
        Statistics {
            foreign_address_failures: self.address_cache.store_failures(),
        }
    }
    /// Foreign addresses dropped locally or lost without a PEERSTORE result.
    pub fn address_cache_drops(&self) -> u64 {
        self.address_cache.dropped()
    }

    /// Adopt a canonical connection only after external ACL/credential checks.
    pub fn admit(
        &mut self,
        c: gnunet_service_runtime::connection::Connection,
    ) -> Result<gnunet_transport::ClientId, Fault> {
        if self.stopped {
            return Err(Fault::Closed);
        }
        let server = self.server.as_mut().ok_or(Fault::NotReady)?;
        if self.rotation.is_some() {
            return Err(Fault::WouldBlock);
        }
        server.admit(c)
    }
    /// Whether all actual client outputs have drained for soft process shutdown.
    pub fn draining_complete(&self) -> bool {
        self.server.as_ref().is_none_or(Server::draining_complete)
    }
    fn identity(&mut self, identity: Identity<'id>) -> Result<bool, Failure> {
        if let Some(rotation) = &mut self.rotation {
            if rotation.next.epoch() != identity.epoch() {
                return Err(Fault::Stale.into());
            }
            rotation.next = identity;
            return Ok(false);
        }
        if let Some(old) = self.identity {
            if old.epoch() != identity.epoch() {
                return Err("TRANSPORT original PILS source changed without retirement".into());
            }
            if old.peer() != identity.peer() {
                let deadline = Instant::now()
                    .checked_add(self.operation.max(self.native_limits.output))
                    .ok_or(Fault::Overflow)?;
                let server = self.server.as_mut().ok_or(Fault::NotReady)?;
                if let Some(request) = server.burst_request().cloned()
                    && request.selected.is_none()
                {
                    server.cancel_burst(&request.id, gnunet_transport::burst::End::SourceLost)?;
                }
                if let Some(demand) = server.monotime_demand() {
                    server.retire_monotime(&demand.id().clone())?;
                }
                // Fence new admissions but keep the private old DV scope for
                // cleanup on the original Server and its communicator MQs.
                self.rotation = Some(Rotation {
                    next: identity,
                    outputs_drained: false,
                    deadline: Box::pin(tokio::time::sleep_until(deadline)),
                });
                let stamp = self
                    .publications
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .begin_rotation(&mut self.pils)?;
                let original = self.take_original_reservation(stamp)?;
                self.reservation_drain = Some(retirement::Drain::new(original));
                self.discovery.retire_all();
                for row in &mut self.validations {
                    row.retiring = true;
                    row.signature = None;
                    if let Some(operation) = row.operation {
                        self.pils.cancel(operation)?;
                    }
                }
                return Ok(false);
            }
            self.publications
                .as_mut()
                .ok_or(Fault::NotReady)?
                .identity(identity)?;
            self.identity = Some(identity);
            return Ok(false);
        }
        let mut engine = Engine::new(PeerId(*identity.peer().as_bytes()), self.core_limits)?;
        engine.configure_burst(self.burst_policy)?;
        engine.configure_monotime(gnunet_transport::monotime::Policy::checked(
            gnunet_wire::official::RelativeTime::from_micros(
                u64::try_from(self.operation.as_micros()).map_err(|_| Fault::Overflow)?,
            ),
        )?)?;
        self.server = Some(Server::new_with_native(
            engine,
            self.core_limits.clients,
            self.pending_bytes,
            self.native_limits,
        )?);
        self.server
            .as_mut()
            .ok_or(Fault::NotReady)?
            .set_tolerant(self.tolerant);
        self.publications = Some(Publications::new(identity, self.publication_limits)?);
        self.identity = Some(identity);
        self.maintenance.reset();
        self.identity_generation = self
            .identity_generation
            .checked_add(1)
            .ok_or(Fault::Overflow)?;
        self.dv_scope = Some(crate::sender::DvScope::allocated(
            identity,
            self.identity_generation,
        ));
        Ok(true)
    }
    fn finish_rotation(
        &mut self,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Failure> {
        let Some(rotation) = &self.rotation else {
            return Ok(false);
        };
        let mut i = 0;
        while i < self.validations.len() {
            if self.validations[i].operation.is_none() {
                let old = self.validations.swap_remove(i);
                observe(Event::ValidationFailed {
                    original: old.request.id().clone(),
                    reason: pils::Reason::Cancelled,
                });
            } else {
                i += 1;
            }
        }
        if !rotation.outputs_drained
            || self.pils.pending_jobs() != 0
            || self.server.as_ref().is_some_and(Server::dv_source_active)
            || !self.validations.is_empty()
            || self
                .publications
                .as_ref()
                .is_none_or(|p| !p.rotation_quiescent())
            || self
                .reservation_drain
                .as_ref()
                .is_none_or(|d| !d.finished())
        {
            return Ok(false);
        }
        if !self.pils.reusable() || !self.writer.reusable() {
            self.restart_native = true;
            return Err(Fault::Unavailable.into());
        }
        let identity = self.pils.identity().ok_or(Fault::NotReady)?;
        if identity != rotation.next {
            return Err(Fault::Stale.into());
        }
        if identity.expiration().as_micros() <= utc {
            return Err(Fault::Deadline.into());
        }
        let generation = self
            .identity_generation
            .checked_add(1)
            .ok_or(Fault::Overflow)?;
        let server = self.server.as_mut().ok_or(Fault::NotReady)?;
        let publications = self.publications.as_mut().ok_or(Fault::NotReady)?;
        // The same Server keeps the communicator streams, ADD ownership and
        // durable monotime book.
        publications.finish_rotation(identity)?;
        server.replace_local_peer(PeerId(*identity.peer().as_bytes()))?;
        self.identity = Some(identity);
        self.reservation_drain = None;
        self.rotation = None;
        self.maintenance.reset();
        self.identity_generation = generation;
        self.dv_scope = Some(crate::sender::DvScope::allocated(identity, generation));
        observe(Event::IdentityActivated {
            identity,
            generation,
        });
        Ok(true)
    }
    /// True only when a native dependency actually ended/refused its original
    /// source. A factory may allocate a fresh owner after full original drain;
    /// it must never replay old Engine input, tasks or typed callbacks.
    pub fn native_restart_requested(&self) -> bool {
        self.restart_native
    }
    /// After physical full retirement, transfer any actual pending stamp to the
    /// caller's mandatory drain before these branded instances may be dropped.
    pub fn take_reservation_drain(&mut self) -> Result<Option<retirement::Drain<'id>>, Fault> {
        if !self.stopped {
            return Err(Fault::NotReady);
        }
        Ok(self.reservation_drain.take().filter(|d| !d.finished()))
    }
    fn pils_event(
        &mut self,
        event: pils::Event<'id, SignTask>,
        times: Times,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Failure> {
        let utc = times.absolute().as_micros();
        match event {
            pils::Event::Identity { identity, .. } => {
                let previous = self.identity;
                let was_rotating = self.rotation.is_some();
                let first = self.identity(identity)?;
                if !was_rotating && self.rotation.is_some() {
                    observe(Event::IdentityRetiring {
                        previous: previous.ok_or(Fault::Stale)?,
                        observed: identity,
                    });
                }
                if first {
                    observe(Event::Ready(identity));
                }
            }
            pils::Event::Signature {
                origin: SignTask::Validation(id),
                peer,
                signature,
            } => {
                let row = self
                    .validations
                    .iter_mut()
                    .find(|v| v.request.id() == &id)
                    .ok_or(Fault::Stale)?;
                row.operation = None;
                if peer.as_bytes() != &row.request.signer().0 {
                    return Err(Fault::Authentication.into());
                }
                if !row.retiring {
                    row.signature = Some(*signature.as_bytes());
                }
            }
            pils::Event::Signature {
                origin,
                peer,
                signature,
            } => {
                self.publications
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .signature(
                        origin,
                        peer,
                        signature,
                        self.server.as_ref().ok_or(Fault::NotReady)?,
                    )?;
            }
            pils::Event::FeedWritten(origin) => {
                self.publications
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .feed_written(origin, self.server.as_mut().ok_or(Fault::NotReady)?)?;
            }
            pils::Event::Failed {
                origin: SignTask::Validation(id),
                reason,
            } => {
                if let Some(i) = self.validations.iter().position(|v| v.request.id() == &id) {
                    self.validations.swap_remove(i);
                }
                if let Some(server) = &mut self.server
                    && server.validation_live(&id)
                {
                    server.cancel_validation(&id)?;
                }
                observe(Event::ValidationFailed {
                    original: id,
                    reason,
                });
            }
            pils::Event::Failed { origin, reason } => {
                let original = origin.clone();
                self.publications
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .signature_failed(origin, utc)?;
                // Failure is an observed original result, never retried as a
                // successful signature/ACK. Publication's pure retry policy
                // may create a distinct future original offer.
                observe(Event::PublicationFailed { original, reason });
            }
            pils::Event::SourceLost { cause, .. } => {
                self.restart_native = true;
                return Err(cause);
            }
            pils::Event::Connected(_) | pils::Event::Activity => observe(Event::Activity),
        }
        Ok(())
    }
    fn validation_step(&mut self, times: Times) -> Result<bool, Failure> {
        let utc = times.absolute().as_micros();
        let Some(server) = &mut self.server else {
            return Ok(false);
        };
        let mut changed = false;
        for row in &mut self.validations {
            let live = server.validation_live(row.request.id());
            if (!live || !row.bounds.live(utc)) && !row.retiring {
                row.retiring = true;
                row.signature = None;
                if live {
                    server.cancel_validation(row.request.id())?;
                }
                if let Some(op) = row.operation {
                    self.pils.cancel(op)?;
                }
                changed = true;
            }
            if !row.retiring
                && let Some(signature) = row.signature
            {
                match server.complete_validation_at(
                    row.request.id(),
                    row.request.signer(),
                    signature,
                    times,
                ) {
                    Ok(()) => {
                        row.signature = None;
                        row.retiring = true;
                        changed = true;
                    }
                    Err(Fault::Capacity | Fault::WouldBlock) => {}
                    Err(Fault::Stale | Fault::NotFound) => {
                        row.signature = None;
                        row.retiring = true;
                        changed = true;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        self.validations
            .retain(|r| !r.retiring || r.operation.is_some());
        if self.validations.len() < self.core_limits.control_messages
            && let Some(request) = server.validation_request()
            && !self
                .validations
                .iter()
                .any(|v| v.request.id() == request.id())
        {
            try_reserve_bounded(&mut self.validations, self.core_limits.control_messages, 1)?;
            self.validations.push(Validation {
                request: request.clone(),
                bounds: Bounds::after(utc, self.operation)?,
                operation: None,
                signature: None,
                retiring: false,
            });
            changed = true;
        }
        for row in &mut self.validations {
            if row.retiring || row.operation.is_some() || row.signature.is_some() {
                continue;
            }
            match self.pils.sign(
                SignTask::Validation(row.request.id().clone()),
                EddsaPublicKey::from_bytes(row.request.signer().0),
                row.request.region(),
                row.bounds,
            ) {
                Ok(op) => {
                    row.operation = Some(op);
                    server.claim_validation(row.request.id())?;
                    changed = true;
                    break;
                }
                Err(r)
                    if matches!(
                        r.reason,
                        Fault::NotReady | Fault::Capacity | Fault::WouldBlock
                    ) => {}
                Err(r) => return Err(r.reason.into()),
            }
        }
        Ok(changed)
    }
    /// Drive every child/native guard before logical sampling. Each call does a
    /// finite round across sources; an unchanged Pending round never self-wakes.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        generation: &mut Reservations,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<(), Failure>> {
        self.poll_with_transport(cx, generation, observe, &mut poll_native)
    }
    /// Drive the same guards/providers/maintenance with an actual native IO
    /// observer. The production DV session consumes this port; callbacks may
    /// use only these disjoint ports and never reenter this Owner/Scheduler.
    pub fn poll_with_transport(
        &mut self,
        cx: &mut Context<'_>,
        generation: &mut Reservations,
        observe: &mut impl FnMut(Event<'id>),
        transport: &mut impl FnMut(
            &mut Context<'_>,
            TransportTurn<'_, 'id, E>,
        ) -> Poll<Result<TurnProgress, Failure>>,
    ) -> Poll<Result<(), Failure>> {
        match self.poll_inner(cx, generation, observe, transport) {
            Poll::Ready(Err(original)) => {
                let cleanup = self.stop(observe);
                Poll::Ready(Err(Box::new(crate::Failures {
                    original: Some(original),
                    cleanup,
                })))
            }
            result => result,
        }
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        generation: &mut Reservations,
        observe: &mut impl FnMut(Event<'id>),
        transport: &mut impl FnMut(
            &mut Context<'_>,
            TransportTurn<'_, 'id, E>,
        ) -> Poll<Result<TurnProgress, Failure>>,
    ) -> Poll<Result<(), Failure>> {
        if self.stopped {
            return Poll::Ready(Err(Fault::Closed.into()));
        }
        self.pils.native_guard(cx)?;
        self.writer.native_guard(cx);
        if !self.pils.reusable() || !self.writer.reusable() {
            // Native guards may have queued multiple original completions
            // before SourceLost. Fence old Engine immediately; stop() drains
            // all those actual original outcomes and independent causes.
            self.restart_native = true;
            return Poll::Ready(Err(Fault::Unavailable.into()));
        }
        let mut changed = self.sender.native_guard(cx);
        if let Some(server) = &mut self.server {
            changed |= self.burst.native_guard(server, &self.clock, cx)?;
        }
        if let Some(server) = &mut self.server {
            let result = server.poll_native_guard(cx);
            if let Some(original) = server.take_native_retirement() {
                observe(Event::NativeRetired(original));
            }
            changed |= result?.is_some();
            while let Some(original) = server.take_monitor_retirement() {
                observe(Event::Transport(NativeStep::MonitorRetired(original)));
                changed = true;
            }
        }
        // These children all own and register their original hard deadlines
        // before their own CLIENT logical waits. No hidden task drives them.
        match self
            .discovery
            .poll(cx, None, &mut |e| observe(Event::Discovery(e)))
        {
            Poll::Ready(Ok(_)) => changed = true,
            Poll::Ready(Err(e)) => {
                self.restart_native = true;
                return Poll::Ready(Err(Box::new(e)));
            }
            Poll::Pending => {}
        }
        match self.nat.poll(cx, None) {
            Poll::Ready(Ok(nat::Progress::Ended(end))) => {
                self.restart_native = matches!(
                    &end.source.cause,
                    nat::Cause::Deadline
                        | nat::Cause::WriteDeadline
                        | nat::Cause::FirstInputDeadline
                        | nat::Cause::Eof
                        | nat::Cause::Io(_)
                );
                observe(Event::Nat(nat::Progress::Ended(end)));
                return Poll::Ready(Err(
                    "TRANSPORT original zero-binding NAT source ended".into()
                ));
            }
            Poll::Ready(Ok(p)) => {
                if matches!(p, nat::Progress::Notification { .. }) {
                    // This source registered flags0/no callbacks. Keep the
                    // actual held frame in its original End rather than
                    // releasing it or inventing a callback under another owner.
                    observe(Event::Nat(p));
                    return Poll::Ready(Err(Fault::Malformed.into()));
                }
                observe(Event::Nat(p));
                changed = true;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(Box::new(e))),
            Poll::Pending => {}
        }
        // Validated addresses are discovery hints. A cache failure belongs to
        // PEERSTORE's owner and cannot retire authenticated TRANSPORT streams.
        let cache_failure = if self.address_cache.reusable() {
            match self.address_cache.poll(cx) {
                Poll::Ready(Ok(())) => {
                    changed = true;
                    None
                }
                Poll::Ready(Err(cause)) => Some(
                    self.address_cache
                        .take_error()
                        .unwrap_or_else(|| Box::new(cause)),
                ),
                Poll::Pending => None,
            }
        } else {
            self.address_cache.take_error()
        };
        if let Some(error) = cache_failure {
            observe(Event::AddressCacheFailed(error));
            let (retired, cleanup) = self.address_cache.retire_now();
            if let Some(retired) = retired {
                observe(Event::AddressCacheWriteRetired(retired));
            }
            for error in cleanup {
                observe(Event::AddressCacheFailed(error));
            }
            changed = true;
        }
        match self.hello.poll(cx) {
            Poll::Ready(Ok(done)) => {
                if self.rotation.is_some() {
                    self.publications
                        .as_mut()
                        .ok_or(Fault::NotReady)?
                        .retire_hello(&done.origin)?;
                    let error = match &done.result {
                        Ok(actual)
                            if matches!(
                                actual.outcome,
                                ps::hello::AddOutcome::StoreResult(_)
                                    | ps::hello::AddOutcome::ExistingNewer { .. }
                            ) =>
                        {
                            None
                        }
                        Ok(actual) => Some(format!(
                            "TRANSPORT old HELLO helper cannot prove source reuse after {:?}",
                            actual.outcome
                        )),
                        Err(error) => Some(format!(
                            "TRANSPORT old HELLO helper source cannot be reused: {error}"
                        )),
                    };
                    observe(Event::HelloRetired(done));
                    if let Some(error) = error {
                        self.restart_native = true;
                        return Poll::Ready(Err(error.into()));
                    }
                } else {
                    self.restart_native |= done.result.is_err();
                    self.publications
                        .as_mut()
                        .ok_or(Fault::NotReady)?
                        .hello_finished(done)?;
                }
                changed = true
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        let times = self.clock.sample()?;
        let utc = times.absolute().as_micros();
        match self.pils.poll(cx) {
            Poll::Ready(Ok(e)) => {
                self.pils_event(e, times, observe)?;
                changed = true
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        if !self.pils.reusable() || !self.writer.reusable() {
            self.restart_native = true;
            return Poll::Ready(Err(Fault::Unavailable.into()));
        }
        match self.writer.poll(cx) {
            Poll::Ready(Ok(crate::writer::Event::SourceLost(error))) => {
                self.restart_native = true;
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(event)) => {
                self.restart_native |= !self.writer.reusable();
                if let Some(publications) = &mut self.publications {
                    if self.rotation.is_some() {
                        publications.retire_store(&event)?;
                        observe(Event::PublicationRetired(event));
                    } else {
                        publications.stored(event)?;
                    }
                }
                changed = true;
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {}
        }
        if !self.pils.reusable() || !self.writer.reusable() {
            self.restart_native = true;
            return Poll::Ready(Err(Fault::Unavailable.into()));
        }
        if let Some(rotation) = &mut self.rotation {
            if rotation.deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(Fault::Deadline.into()));
            }
            let server = self.server.as_mut().ok_or(Fault::NotReady)?;
            let outputs = server.poll_identity_outputs(cx, &mut self.address_cache);
            if let Some(original) = server.take_native_retirement() {
                observe(Event::NativeRetired(original));
                changed = true;
            }
            while let Some(original) = server.take_monitor_retirement() {
                observe(Event::Transport(NativeStep::MonitorRetired(original)));
                changed = true;
            }
            if let Some(outcome) = server.take_burst_outcome() {
                observe(Event::Burst(outcome));
                changed = true;
            }
            if let Poll::Ready(Err(error)) = outputs {
                return Poll::Ready(Err(Box::new(error)));
            }
            let drained = outputs.is_ready();
            changed |= drained && !rotation.outputs_drained;
            rotation.outputs_drained = drained;
            if let Some(drain) = &mut self.reservation_drain
                && !drain.finished()
            {
                match drain.poll(cx, generation) {
                    Poll::Pending => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(Box::new(e))),
                    Poll::Ready(Ok(outcome)) => {
                        let burned = if let retirement::ReservationOutcome::RangeBurned {
                            original,
                            actual,
                        } = &outcome
                            && let retirement::RangeOrigin::Flow(demand) = original.origin()
                        {
                            server.burn_monotime(demand.id(), actual.span())
                        } else {
                            Ok(())
                        };
                        let failure = match &outcome {
                            retirement::ReservationOutcome::Failed { error, .. } => {
                                Some(error.boxed())
                            }
                            retirement::ReservationOutcome::Mismatched { .. } => {
                                Some(Box::new(Fault::Stale) as Failure)
                            }
                            _ => None,
                        };
                        observe(Event::ReservationRetired(outcome));
                        burned?;
                        changed = true;
                        if let Some(error) = failure {
                            return Poll::Ready(Err(error));
                        }
                    }
                }
            }
            changed |= self.finish_rotation(utc, observe)?;
            if self.rotation.is_some() {
                return if changed {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                };
            }
        } else {
            match generation.poll(cx) {
                Poll::Ready(Ok(Some(receipt))) => {
                    match receipt {
                        generation::Completion::Stamp(receipt) => {
                            self.publications
                                .as_mut()
                                .ok_or(Fault::NotReady)?
                                .reservation(
                                    receipt,
                                    self.server.as_ref().ok_or(Fault::NotReady)?,
                                    utc,
                                )?;
                        }
                        generation::Completion::Range(actual) => match actual.purpose() {
                            generation::Purpose::Flow => {
                                let outcome = self.sender.complete(
                                    actual,
                                    self.server.as_mut().ok_or(Fault::NotReady)?,
                                    self.identity.ok_or(Fault::NotReady)?,
                                    times,
                                )?;
                                observe(Event::FlowRange(outcome));
                            }
                            generation::Purpose::Dv => {
                                let original = self.dv_range.take().ok_or(Fault::Stale)?;
                                if original.request() != actual.request() {
                                    return Poll::Ready(Err(Fault::Stale.into()));
                                }
                                let live = self.dv_scope().as_ref() == Some(original.scope())
                                    && self.dv_identity().is_some_and(|identity| {
                                        identity.expiration() > times.absolute()
                                    })
                                    && utc < actual.request().expires()
                                    && Instant::now() < actual.request().hard()
                                    && utc <= actual.span().last();
                                if live {
                                    observe(Event::DvRange { original, actual });
                                } else {
                                    observe(Event::ReservationRetired(
                                        retirement::ReservationOutcome::RangeBurned {
                                            original: retirement::RetiredRange::dv(original),
                                            actual,
                                        },
                                    ));
                                }
                            }
                        },
                    }
                    changed = true;
                }
                Poll::Ready(Ok(None)) | Poll::Pending => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Box::new(e))),
            }
        }
        // Official PILS run() creates its initial identity and connect sends
        // the current signed HELLO immediately. Wait under Pils' original
        // initialization/native bounds; never reset its current address set
        // with an invented startup FEED. Real ADD/DEL publications remain below.
        if let (Some(server), Some(identity)) = (&mut self.server, self.identity) {
            let mut signer = TransportSigner(identity.peer());
            let result = transport(
                cx,
                NativeTurn {
                    server,
                    times,
                    work: NativeWork::Io(&mut signer),
                    entropy: &mut self.entropy,
                    store: &mut self.address_cache,
                },
            );
            if let Some(original) = server.take_native_retirement() {
                observe(Event::NativeRetired(original));
            }
            match result {
                Poll::Ready(Ok(TurnProgress::Cleanup)) => changed = true,
                Poll::Ready(Ok(TurnProgress::Settled(s))) => {
                    self.maintenance.observe_io(&s);
                    observe(Event::Transport(s));
                    changed = true
                }
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {}
            }
            {
                let discovery = server.discover_at(
                    times,
                    &mut self.discovery,
                    discovery::CANDIDATE_SCAN_QUANTUM,
                );
                let discovery = match discovery {
                    Ok(step) => Some(step),
                    Err(Fault::WouldBlock | Fault::Capacity | Fault::NotReady) => None,
                    Err(e) => return Poll::Ready(Err(Box::new(e))),
                };
                if discovery.is_some_and(|step| {
                    !matches!(
                        step,
                        gnunet_transport_ipc_host::discovery::DiscoveryStep::Idle
                    )
                }) {
                    changed = true;
                }
            }
            if let Some(work) = self.maintenance.poll_due(cx) {
                let result = transport(
                    cx,
                    NativeTurn {
                        server,
                        times,
                        work: NativeWork::Maintenance(work),
                        entropy: &mut self.entropy,
                        store: &mut self.address_cache,
                    },
                );
                if let Some(original) = server.take_native_retirement() {
                    observe(Event::NativeRetired(original));
                }
                match result {
                    Poll::Ready(Ok(progress)) => {
                        self.maintenance.observe_turn(&progress)?;
                        if let TurnProgress::Settled(step) = progress {
                            observe(Event::Transport(step));
                        }
                        changed = true;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => {}
                }
            }
            let (progress, outcome) =
                self.sender
                    .advance(server, identity, &mut self.clock, generation, times)?;
            changed |= progress;
            changed |= self.sender.native_guard(cx);
            if let Some(outcome) = outcome {
                observe(Event::FlowRange(outcome));
            }
            if let Some(publications) = &mut self.publications {
                changed |= publications.advance(
                    server,
                    &mut self.pils,
                    &mut self.writer,
                    generation,
                    &mut self.hello,
                    utc,
                )?;
            }
        }
        if self.server.is_some() {
            changed |= self.validation_step(times)?;
        }
        if let Some(server) = &mut self.server {
            let (progress, outcome) =
                self.burst
                    .advance(server, &mut self.discovery, &mut self.clock, times, cx)?;
            changed |= progress;
            if let Some(outcome) = outcome {
                observe(Event::Burst(outcome));
            }
        }
        if changed {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    /// Permanently retire every original physical native owner. Worker drain and
    /// join remain the caller's separate explicit lifecycle obligation.
    pub fn stop(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Vec<Failure> {
        if self.stopped {
            return Vec::new();
        }
        self.stopped = true;
        // Keep only exact old-Server cleanup access. Public dv_scope() and
        // dv_times() remain unavailable after this terminal state.
        if let Some(p) = &mut self.publications {
            p.retire();
        }
        let mut errors = Vec::new();
        if let Some(server) = &mut self.server {
            if let Err(e) = server.shutdown() {
                errors.push(Box::new(e) as Failure)
            }
            if let Some(original) = server.take_native_retirement() {
                observe(Event::NativeRetired(original));
            }
            while let Some(original) = server.take_monitor_retirement() {
                observe(Event::Transport(NativeStep::MonitorRetired(original)));
            }
        }
        if self.reservation_drain.is_none()
            && let Some(publications) = &mut self.publications
        {
            let stamp = publications.take_retired_stamp();
            match stamp.and_then(|stamp| self.take_original_reservation(stamp)) {
                Ok(original) => self.reservation_drain = Some(retirement::Drain::new(original)),
                Err(e) => errors.push(Box::new(e) as Failure),
            }
        }
        self.burst.after_physical_retirement();
        if let Some(server) = &mut self.server {
            if let Some(request) = server.burst_request().cloned()
                && request.selected.is_none()
                && let Err(error) =
                    server.cancel_burst(&request.id, gnunet_transport::burst::End::SourceLost)
            {
                errors.push(Box::new(error));
            }
            if let Some(outcome) = server.take_burst_outcome() {
                observe(Event::Burst(outcome));
            }
        }
        self.pils.close();
        self.writer.close();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // Both providers are already physically stopped; polling here drains
        // their retained originals without a clock, socket IO or new admission.
        loop {
            match self.pils.poll(&mut cx) {
                Poll::Ready(Ok(pils::Event::SourceLost { cause, .. })) => {
                    if cause.downcast_ref::<Fault>() != Some(&Fault::Closed) {
                        errors.push(cause);
                    }
                }
                Poll::Ready(Ok(event)) => observe(Event::PilsRetired(event)),
                Poll::Ready(Err(error)) => {
                    errors.push(error);
                    break;
                }
                Poll::Pending => break,
            }
        }
        loop {
            match self.writer.poll(&mut cx) {
                Poll::Ready(Ok(crate::writer::Event::SourceLost(error))) => {
                    if error.downcast_ref::<Fault>() != Some(&Fault::Closed) {
                        errors.push(error);
                    }
                }
                Poll::Ready(Ok(event)) => observe(Event::PublicationRetired(event)),
                Poll::Ready(Err(error)) => {
                    errors.push(error);
                    break;
                }
                Poll::Pending => break,
            }
        }
        if let Some(end) = self.nat.close() {
            observe(Event::Nat(nat::Progress::Ended(end)));
        }
        self.discovery
            .close_all(&mut |e| observe(Event::Discovery(e)));
        let (retired, cleanup) = self.address_cache.retire_now();
        errors.extend(cleanup);
        if let Some(done) = retired {
            if let Some(error) = &done.failure {
                errors.push(error.boxed());
            }
            observe(Event::AddressCacheWriteRetired(done));
        }
        errors.extend(self.hello.close());
        if let Some(done) = self.hello.take_retired() {
            observe(Event::HelloRetired(done));
        }
        self.validations.clear();
        self.maintenance.reset();
        errors
    }
}
impl<E: Entropy> Drop for Owner<'_, E> {
    fn drop(&mut self) {
        let _cleanup = self.stop(&mut |_| {});
    }
}
