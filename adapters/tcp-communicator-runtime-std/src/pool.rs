mod backing;
use self::backing::Backing;
use crate::{
    NativeConnect, NetworkView, PeerEndpoint,
    listeners::Listeners,
    network::{LinkLocalScope, permits_address},
};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_service_runtime::{connection::Connection, network::IpFamilies};
use gnunet_tcp_communicator_core::{
    registry::{
        DirectAddress, Instance, NativeAddress, OutboundAddress, Registry, ReversalAddress,
    },
    session::{Effect, Identity, Phase, Policy, ResultKind, Scope, Session, Time},
};
use gnunet_tcp_communicator_host::{
    AdmissionMark, Capacity, Clock, Communicator, CreateId, CreateRequest, HandshakeBounds,
    HostError, ManagerCapacity, NativeAdmission, OwnedFailure, Progress, RetiredSession,
    ServiceConnections, SessionId,
};
use gnunet_types::{Entropy, Error};
use std::{
    io,
    net::Ipv4Addr,
    task::{Context, Poll},
};
/// Native admission failure. The original failed native resource is closed
/// before its pure registry/constructor right is released.
#[derive(Debug)]
pub enum AdmissionError {
    /// Actual bounded/protocol/key/entropy refusal.
    Core(Error),
    /// Actual original native socket error.
    Native(io::Error),
}
impl From<Error> for AdmissionError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}
impl From<io::Error> for AdmissionError {
    fn from(e: io::Error) -> Self {
        Self::Native(e)
    }
}
impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for AdmissionError {}
/// Borrow the identity and registry scope for one generation. The pool
/// provides storage for up to the configured number of active sessions.
pub struct Setup<'a, Services = ServiceConnections> {
    /// Connected PEERSTORE and TRANSPORT streams, or their existing registered owner.
    pub services: Services,
    /// Current verified local identity capability for this caller-owned epoch.
    pub identity: Identity<'a>,
    /// One original registry scope; old tokens prevent resetting this scope.
    pub scope: &'a mut Scope,
    /// Original official crypto/timer defaults or explicit caller policy.
    pub policy: Policy,
    /// Physical IPC bounds.
    pub ipc: Capacity,
    /// Fixed active session, callback and CREATE bounds.
    pub capacity: ManagerCapacity,
}
/// Unique original IPv4 port-zero request. Copies of its diagnostic registry
/// identity do not grant another NAT submission or Session constructor right.
#[derive(Debug)]
#[must_use]
pub struct Reversal<'pool> {
    id: Instance<'pool>,
    peer: EddsaPublicKey,
    remote: Ipv4Addr,
    admission_mark: AdmissionMark,
}
impl<'pool> Reversal<'pool> {
    /// Exact original registry allocation.
    pub const fn id(&self) -> Instance<'pool> {
        self.id
    }
    /// Expected signer, not authenticated by the clear probe.
    pub const fn peer(&self) -> EddsaPublicKey {
        self.peer
    }
    /// Actual original IPv4 target, with the reversal port omitted.
    pub const fn remote(&self) -> Ipv4Addr {
        self.remote
    }
}
/// Actual manager progress or release of one original closed generation.
#[derive(Debug)]
pub enum PoolProgress {
    /// Original native/service/callback activity, preserving original session ID.
    Manager(Progress),
    /// Closed original physical generation returned its original backing.
    Retired(SessionId),
}

struct Ingress<'a> {
    address: NativeAddress,
    network: u32,
    preamble: Option<(&'a [u8], HandshakeBounds)>,
}

impl<'a> Ingress<'a> {
    fn new(
        peer: PeerEndpoint,
        preamble: Option<(&'a [u8], HandshakeBounds)>,
    ) -> Result<Self, Error> {
        Ok(Self {
            address: NativeAddress::new(peer.address)?,
            network: peer.network,
            preamble,
        })
    }
}

/// Bounded reusable TCP session owner. The manager drops native/service resources
/// before registry/backing ownership. This owner creates no service or key source.
pub struct Pool<'a> {
    manager: Communicator<'a>,
    registry: Registry<'a>,
    backing: Backing<'a>,
    identity: Identity<'a>,
    policy: Policy,
    families: IpFamilies,
    socket_policy: gnunet_service_runtime::network::SocketPolicy,
    link_local_scope: LinkLocalScope,
    capacity: usize,
    yield_due: bool,
    epoch: Option<crate::epoch::Epoch>,
    touched: bool,
    retiring: bool,
}
impl<'a> Pool<'a> {
    /// Consume genuinely connected service owners. Failed setup closes these
    /// newly transferred physical resources.
    /// The allowed native routes are independent of which listeners are open.
    pub fn new(setup: Setup<'a>, families: IpFamilies) -> Result<Self, HostError> {
        let manager = Communicator::new(setup.services, setup.ipc, setup.capacity)?;
        Self::from_manager(
            Setup {
                services: manager,
                identity: setup.identity,
                scope: setup.scope,
                policy: setup.policy,
                ipc: setup.ipc,
                capacity: setup.capacity,
            },
            families,
        )
    }
    /// Resume the exact registered IPC owner with fresh session backing and keys.
    /// No REGISTER or address ADD is copied or replayed by this constructor.
    pub(crate) fn resume(
        setup: Setup<'a, gnunet_tcp_communicator_host::Resources>,
        families: IpFamilies,
    ) -> Result<Self, HostError> {
        if !setup.services.input_idle() || !setup.services.matches_policy(setup.ipc, setup.capacity)
        {
            return Err(Error::InvalidInput.into());
        }
        let manager = setup
            .services
            .resume()
            .map_err(|rejected| HostError::Core(rejected.reason))?;
        Self::from_manager(
            Setup {
                services: manager,
                identity: setup.identity,
                scope: setup.scope,
                policy: setup.policy,
                ipc: setup.ipc,
                capacity: setup.capacity,
            },
            families,
        )
    }
    fn from_manager(
        setup: Setup<'a, Communicator<'a>>,
        families: IpFamilies,
    ) -> Result<Self, HostError> {
        let Setup {
            services,
            identity,
            scope,
            policy,
            ipc,
            capacity,
        } = setup;
        let metadata = capacity.sessions.checked_mul(2).ok_or(Error::Capacity)?;
        if capacity.sessions == 0 {
            return Err(Error::InvalidInput.into());
        }
        let backing = Backing::new(policy.max_backpressure, ipc.callbacks)?;
        let manager = services;
        Ok(Self {
            manager,
            registry: Registry::owned(scope, metadata)?,
            backing,
            identity,
            policy,
            families,
            socket_policy: Default::default(),
            link_local_scope: Default::default(),
            capacity: capacity.sessions,
            yield_due: false,
            epoch: None,
            touched: false,
            retiring: false,
        })
    }
    pub(crate) const fn families(&self) -> IpFamilies {
        self.families
    }
    pub(crate) fn with_listeners(mut self, listeners: &Listeners) -> Self {
        self.socket_policy = listeners.socket_policy().clone();
        self.link_local_scope = listeners.link_local_scope();
        self
    }
    /// Bind the unique original durable epoch before any native/backend work.
    /// Wrong identities or an already-used pool return the same original token.
    pub fn bind_epoch(
        &mut self,
        epoch: crate::epoch::Epoch,
    ) -> Result<(), gnunet_types::Rejected<crate::epoch::Epoch>> {
        let reason = if self.touched || self.epoch.is_some() {
            Some(Error::Conflict)
        } else {
            (self.identity.public() != epoch.peer).then_some(Error::Authentication)
        };
        if let Some(reason) = reason {
            return Err(gnunet_types::Rejected {
                reason,
                value: epoch,
            });
        }
        self.epoch = Some(epoch);
        Ok(())
    }
    /// Consume/close the original service sockets only after all actual peers,
    /// callbacks and pending bytes drained and no backend uncertainty remains.
    /// An error returns this same original pool; no clean proof is fabricated.
    #[expect(
        clippy::result_large_err,
        reason = "Rejection retains the unique original pooled sockets, callbacks and backing without a new fallible allocation after retirement"
    )]
    pub fn into_quiescent(self) -> Result<crate::epoch::Quiescent, gnunet_types::Rejected<Self>> {
        if !self.is_empty()
            || self.registry.occupied() != 0
            || !self.manager.is_quiescent()
            || self.manager.peerstore_recovery_required()
            || self.epoch.is_none()
        {
            return Err(gnunet_types::Rejected {
                reason: Error::WouldBlock,
                value: self,
            });
        }
        let mut original = self;
        let Some(epoch) = original.epoch.take() else {
            return Err(gnunet_types::Rejected {
                reason: Error::Conflict,
                value: original,
            });
        };
        drop(original);
        Ok(crate::epoch::Quiescent { epoch })
    }
    /// Retire this peer epoch while retaining its original registered IPC owner.
    /// The proof belongs only to the old durable epoch; retained resources carry
    /// no old key, registry borrow, session or successful backend callback.
    #[expect(
        clippy::result_large_err,
        reason = "Refusal retains this original pool and all native framing without another allocation"
    )]
    pub fn into_resources(
        mut self,
    ) -> Result<
        (
            gnunet_tcp_communicator_host::Resources,
            crate::epoch::Quiescent,
        ),
        gnunet_types::Rejected<Self>,
    > {
        if !self.is_empty()
            || self.registry.occupied() != 0
            || !self.manager.identity_quiescent()
            || self.manager.peerstore_recovery_required()
        {
            return Err(gnunet_types::Rejected {
                reason: Error::WouldBlock,
                value: self,
            });
        }
        let Some(epoch) = self.epoch.take() else {
            return Err(gnunet_types::Rejected {
                reason: Error::NotReady,
                value: self,
            });
        };
        let Self {
            manager,
            registry,
            backing,
            identity,
            policy,
            families,
            socket_policy,
            link_local_scope,
            capacity,
            yield_due,
            epoch: _,
            touched,
            retiring,
        } = self;
        match manager.into_resources() {
            Ok(resources) => Ok((resources, crate::epoch::Quiescent { epoch })),
            Err(rejected) => Err(gnunet_types::Rejected {
                reason: rejected.reason,
                value: Self {
                    manager: rejected.value,
                    registry,
                    backing,
                    identity,
                    policy,
                    families,
                    socket_policy,
                    link_local_scope,
                    capacity,
                    yield_due,
                    epoch: Some(epoch),
                    touched,
                    retiring,
                },
            }),
        }
    }
    /// Actual original manager counters/gauge, with retired counters preserved.
    #[must_use]
    pub fn metrics(&self) -> gnunet_tcp_communicator_core::metrics::Metrics {
        self.manager.metrics()
    }
    /// Number of original live physical generations, never authenticated peers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.manager.len()
    }
    /// Whether no original session generation remains.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.manager.is_empty()
    }
    /// Remaining physical session slots, independent of queue or wire credit.
    #[must_use]
    pub fn available(&self) -> usize {
        self.capacity - self.len()
    }
    /// Inspect actual phase/crypto state for this original manager token.
    pub fn core(&self, id: &SessionId) -> Result<&Session<'a>, Error> {
        self.manager.core(id)
    }
    /// Actual physical TRANSPORT attachment of this original manager.
    #[must_use]
    pub fn transport_online(&self) -> bool {
        self.manager.transport_online()
    }
    /// Current original TRANSPORT callback-source generation.
    #[must_use]
    pub fn transport_epoch(&self) -> u64 {
        self.manager.transport_epoch()
    }
    /// Current peer queue announcements and already admitted IPC bytes were
    /// wholly written locally. This is neither validation nor a remote ACK.
    #[must_use]
    pub fn transport_reannounced(&self) -> bool {
        self.manager.transport_reannounced()
    }
    /// Attach one genuinely connected replacement MQ to the same manager,
    /// backing, registry, sessions and original durable epoch. A rejected native
    /// owner is returned, never silently replaced or dropped as a success.
    pub fn attach_transport(
        &mut self,
        connection: Connection,
    ) -> Result<(), gnunet_types::Rejected<Connection>> {
        if self.retiring || self.manager.peerstore_recovery_required() {
            return Err(gnunet_types::Rejected {
                reason: Error::Closed,
                value: connection,
            });
        }
        self.manager.attach_transport(connection)
    }
    /// Publish one original actual listening address over the real MQ.
    pub fn advertise(&mut self, id: u32, address: &[u8], network: u32) -> Result<(), HostError> {
        self.touched = true;
        self.manager.advertise(id, address, network)
    }
    /// Withdraw one original address while retaining any native partial frame.
    pub fn withdraw(&mut self, id: u32) -> Result<(), HostError> {
        self.touched = true;
        self.manager.withdraw(id)
    }
    /// Close only this original failed peer; other native sessions stay owned.
    pub fn lost(&mut self, id: &SessionId) -> Result<(), Error> {
        self.manager.lost(id)
    }
    /// Original official CREATE command. Caller must preserve its id/address
    /// while starting real native admission and returning the actual result.
    pub fn command(&self) -> Option<CreateRequest<'_>> {
        self.manager.command()
    }
    /// Preserve this original CREATE result across native admission and shutdown.
    pub fn claim_create(&mut self, id: &CreateId) -> Result<(), HostError> {
        self.touched = true;
        self.manager.claim_create(id)
    }
    /// Return the result only after the actual original native admission decision.
    /// WouldBlock retains the caller's same original result; no connect is replayed.
    pub fn created(&mut self, id: &CreateId, accepted: bool) -> Result<(), HostError> {
        self.touched = true;
        self.manager.created(id, accepted)
    }
    fn check_room(&self) -> Result<(), Error> {
        if self.retiring {
            return Err(Error::Closed);
        }
        if self.available() == 0 {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }
    fn unadmitted(
        &mut self,
        mut core: Box<Session<'a>>,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        // Caller already physically dropped the rejected original native owner.
        core.native_lost();
        while let Some(ticket) = core.next_effect()? {
            if !matches!(core.effect(ticket)?, Effect::Close) {
                return Err(Error::Conflict);
            }
            core.acknowledge(ticket, ResultKind::Success, time, entropy)?;
        }
        self.registry.retire(&core)?;
        self.backing
            .recycle((*core).into_buffers().map_err(|r| r.reason)?);
        Ok(())
    }
    /// Reserve one original port-zero intent without opening a socket or
    /// fabricating a NAT result. Actual submission requires PublishedPool.
    pub fn plan_reversal(
        &mut self,
        peer: EddsaPublicKey,
        address: ReversalAddress<'_>,
    ) -> Result<Reversal<'a>, Error> {
        self.touched = true;
        self.check_room()?;
        if self.families == IpFamilies::V6 {
            return Err(Error::Unavailable);
        }
        if self.registry.pending_reversals() >= self.capacity {
            return Err(Error::Capacity);
        }
        let id = self
            .registry
            .outbound(peer, OutboundAddress::Reverse(address))?;
        Ok(Reversal {
            id,
            peer,
            remote: address.remote(),
            admission_mark: self.manager.admission_mark(),
        })
    }
    /// The only submission gate: this same original intent must still be Planned.
    /// A previously admitted Waiting request is never silently replayed.
    pub fn owns_reversal(&self, original: &Reversal<'a>) -> Result<(), Error> {
        self.registry.reversal_planned(original.id)?;
        if self.registry.target(original.id)? != Some(original.peer) {
            return Err(Error::Authentication);
        }
        if self.registry.numeric_address(original.id)?.ip() != std::net::IpAddr::V4(original.remote)
        {
            return Err(Error::Authentication);
        }
        Ok(())
    }
    /// Record the real original Registration.reverse local-admission receipt.
    /// Its ten-second pending timer is independent of write/remote processing.
    pub fn reversal_admitted(
        &mut self,
        original: &mut Reversal<'a>,
        receipt: &crate::addresses::ReverseWrite<'_, 'a>,
    ) -> Result<(), Error> {
        self.owns_reversal(original)?;
        if receipt.parent() != original.id
            || receipt.peer() != original.peer
            || *receipt.remote().ip() != original.remote
        {
            return Err(Error::Authentication);
        }
        self.registry
            .reversal_admitted(original.id, receipt.admitted_at())?;
        // A Session that predates this actual NAT admission cannot stand in for
        // a new authentication event, even if the intent waited for NAT credit.
        original.admission_mark = self.manager.admission_mark();
        Ok(())
    }
    /// Inspect the exact original pending generation, without granting submission.
    pub fn reversal_live(&self, original: &Reversal<'a>) -> bool {
        self.registry.reversal_current(original.id).is_ok()
    }
    /// Release only this planned/waiting metadata. Native cancellation, if any,
    /// is a separate original WriteId operation on PublishedPool.
    pub fn cancel_reversal(&mut self, original: &Reversal<'a>) -> Result<(), Error> {
        self.registry.cancel_reversal(original.id)
    }
    /// Match the actual Established same-IP Session after replay/challenge. Failed
    /// anonymous prototypes and reused parent slots cannot consume another row.
    pub fn reversal_authenticated(
        &mut self,
        original: &Reversal<'a>,
        id: &SessionId,
        now: u64,
    ) -> Result<(), Error> {
        if !original.admission_mark.precedes(id) {
            return Err(Error::Stale);
        }
        self.registry
            .reversal_authenticated(original.id, self.manager.core(id)?, now)
    }
    /// Consume the pending IP/PID only after an actual current Session reached
    /// Established through its original replay/challenge checks. Other prototypes and other same-IP peers are skipped.
    pub fn complete_reversal(&mut self, original: &Reversal<'a>, now: u64) -> Result<bool, Error> {
        self.registry.reversal_current(original.id)?;
        for core in self.manager.sessions_after(&original.admission_mark)? {
            if core.phase() != Phase::Established
                || core.authenticated_target() != Some(original.peer)
            {
                continue;
            }
            match self.registry.reversal_authenticated(original.id, core, now) {
                Ok(()) => return Ok(true),
                Err(Error::Authentication | Error::Stale | Error::NotReady) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }
    fn prepare_session<T>(
        &mut self,
        instance: Instance<'a>,
        native: T,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<(Box<Session<'a>>, T), AdmissionError> {
        let admission = self.registry.session(instance)?;
        let buffers = match self.backing.acquire() {
            Ok(buffers) => buffers,
            Err(error) => {
                drop(native);
                self.registry
                    .cancel(admission)
                    .map_err(|rejected| rejected.reason)?;
                return Err(error.into());
            }
        };
        match Session::managed(
            admission,
            self.identity,
            buffers,
            self.policy,
            time,
            entropy,
        ) {
            Ok(core) => Ok((Box::new(core), native)),
            Err(rejected) => {
                drop(native);
                let (admission, buffers) = rejected.value;
                self.registry.cancel(admission).map_err(|r| r.reason)?;
                self.backing.recycle(buffers);
                Err(rejected.reason.into())
            }
        }
    }

    fn admit_registered(
        &mut self,
        instance: Instance<'a>,
        connection: Connection,
        ingress: Ingress<'_>,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<SessionId, AdmissionError> {
        let (mut core, connection) = self.prepare_session(instance, connection, time, entropy)?;
        if let Some((_, bounds)) = ingress.preamble
            && let Err(error) = core
                .limit_initial_deadline(bounds.until())
                .and_then(|()| bounds.check(time.now))
        {
            drop(connection);
            self.unadmitted(core, time, entropy)?;
            return Err(error.into());
        }
        let admitted = match ingress.preamble {
            Some((prefix, bounds)) => self.manager.admit_prefixed(
                core,
                connection,
                NativeAdmission {
                    address: ingress.address.as_bytes(),
                    network: ingress.network,
                    prefix,
                    bounds,
                    now: time.now,
                },
            ),
            None => self.manager.admit(
                core,
                connection,
                ingress.address.as_bytes(),
                ingress.network,
            ),
        };
        match admitted {
            Ok(id) => Ok(id),
            Err(rejected) => {
                let (core, connection) = rejected.value;
                drop(connection);
                self.unadmitted(core, time, entropy)?;
                Err(rejected.reason.into())
            }
        }
    }
    /// Adopt this actual accepted native connection using the original Session.
    pub fn accepted(
        &mut self,
        connection: Connection,
        peer: PeerEndpoint,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<SessionId, AdmissionError> {
        self.touched = true;
        self.check_room()?;
        if !permits_address(self.families, peer.address) {
            return Err(Error::Unavailable.into());
        }
        let ingress = Ingress::new(peer, None)?;
        let instance = self.registry.accepted(&ingress.address)?;
        self.admit_registered(instance, connection, ingress, time, entropy)
    }
    /// Continue an original accepted/connectback prototype, including its actual
    /// consumed prefix and the original native/logical targets. No bytes reread.
    pub fn accepted_prefixed(
        &mut self,
        connection: Connection,
        peer: PeerEndpoint,
        prefix: &[u8],
        bounds: HandshakeBounds,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<SessionId, AdmissionError> {
        bounds.check(time.now)?;
        self.touched = true;
        self.check_room()?;
        if !permits_address(self.families, peer.address) {
            return Err(Error::Unavailable.into());
        }
        let ingress = Ingress::new(peer, Some((prefix, bounds)))?;
        let instance = self.registry.accepted(&ingress.address)?;
        self.admit_registered(instance, connection, ingress, time, entropy)
    }
    /// Adopt a real clear probe socket as a separate outbound-role prototype.
    /// The claimed PID only selected this parent; its KX must verify that signer.
    pub fn reversal_probe(
        &mut self,
        original: &Reversal<'a>,
        connection: Connection,
        peer: PeerEndpoint,
        bounds: HandshakeBounds,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<SessionId, AdmissionError> {
        bounds.check(time.now)?;
        self.touched = true;
        self.check_room()?;
        let ingress = Ingress::new(peer, Some((&[], bounds)))?;
        let child = self
            .registry
            .reversal_probe(original.id, &ingress.address, time.now)?;
        self.admit_registered(child, connection, ingress, time, entropy)
    }
    /// Check/register original prototype native deadlines before any outer clock
    /// sample. Deadline failure physically detaches only that original socket.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<OwnedFailure> {
        self.manager.poll_native_guard(cx)
    }
    /// Start an actual nonblocking numeric TCP connect before committing the pure
    /// registry's connected-admission fact. Port-zero requests use the separate
    /// plan_reversal / PublishedPool admission path, never a direct connect.
    pub fn outbound(
        &mut self,
        peer: EddsaPublicKey,
        address: DirectAddress<'_>,
        network: NetworkView<'_>,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<SessionId, AdmissionError> {
        self.touched = true;
        self.check_room()?;
        if !permits_address(self.families, address.socket()) {
            return Err(Error::Unavailable.into());
        }
        let numeric = network.dial_address(self.link_local_scope, address)?;
        let instance = self
            .registry
            .outbound(peer, OutboundAddress::Direct(address))?;
        let connecting = match NativeConnect::begin_with_socket_policy(numeric, &self.socket_policy)
        {
            Ok(c) => c.into_future(),
            Err(error) => {
                self.registry.failed(instance)?;
                return Err(error.into());
            }
        };
        self.registry.connected(instance)?;
        let (core, connecting) = self.prepare_session(instance, connecting, time, entropy)?;
        let category = network.observe(numeric).network;
        match self
            .manager
            .admit_connecting(core, connecting, address.as_bytes(), category)
        {
            Ok(id) => Ok(id),
            Err(rejected) => {
                let (core, connecting) = rejected.value;
                drop(connecting);
                self.unadmitted(core, time, entropy)?;
                Err(rejected.reason.into())
            }
        }
    }
    /// Retire this original identity epoch without creating FINISH/signatures.
    /// Original native/service callbacks still drain before any clean proof.
    pub fn retire_epoch(&mut self, time: Time) -> Result<(), HostError> {
        self.retiring = true;
        self.registry.cancel_reversals();
        self.manager.mark_all_lost();
        self.manager.begin_shutdown(time)
    }
    /// Retire peer work while listener/NAT addresses keep the same service owner.
    pub fn retire_identity_epoch(&mut self) -> Result<(), HostError> {
        self.retiring = true;
        self.registry.cancel_reversals();
        self.manager.begin_identity_retirement();
        self.manager.mark_all_lost();
        Ok(())
    }
    /// Begin authenticated graceful close using the original manager and clock.
    pub fn begin_shutdown(&mut self, time: Time) -> Result<(), HostError> {
        self.retiring = true;
        self.registry.cancel_reversals();
        self.manager.begin_shutdown(time)
    }
    /// Whether original callback/native/service owners have actually drained.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.manager.is_quiescent()
    }
    /// Original service RX frames are also settled before an identity handoff.
    #[must_use]
    pub fn identity_quiescent(&self) -> bool {
        self.manager.identity_quiescent()
    }
    /// Public backend ambiguity is not cleared by a replacement IPC connection.
    #[must_use]
    pub fn history_recovery_required(&self) -> bool {
        self.manager.peerstore_recovery_required()
    }
    fn recycle(&mut self) -> Result<Option<SessionId>, OwnedFailure> {
        let Some(RetiredSession { id, core }) = self.manager.retire_next()? else {
            return Ok(None);
        };
        let failure = |reason: Error| OwnedFailure {
            session: Some(id.clone()),
            cause: reason.into(),
        };
        self.registry.retire(&core).map_err(failure)?;
        let buffers = (*core).into_buffers().map_err(|r| failure(r.reason))?;
        self.backing.recycle(buffers);
        self.yield_due = true;
        Ok(Some(id))
    }
    fn budget(&mut self, cx: &mut Context<'_>) -> bool {
        self.touched = true;
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            true
        } else {
            false
        }
    }
    fn progress(
        &mut self,
        result: Poll<Result<Progress, OwnedFailure>>,
    ) -> Poll<Result<PoolProgress, OwnedFailure>> {
        match result {
            Poll::Ready(Ok(progress)) => {
                if let Some(id) = &progress.session
                    && let Ok(core) = self.manager.core(id)
                    && core.authenticated_target().is_some()
                    && let Err(error) = self.registry.authenticated(core)
                {
                    return Poll::Ready(Err(OwnedFailure {
                        session: Some(id.clone()),
                        cause: error.into(),
                    }));
                }
                self.yield_due = true;
                Poll::Ready(Ok(PoolProgress::Manager(progress)))
            }
            Poll::Ready(Err(original)) => {
                self.yield_due = true;
                Poll::Ready(Err(original))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    /// Drive existing original connections with the canonical time provider.
    pub fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        clock: &mut (impl Clock + gnunet_tcp_communicator_host::history::ReplayHistory),
        entropy: &mut impl Entropy,
    ) -> Poll<Result<PoolProgress, OwnedFailure>> {
        if self.budget(cx) {
            return Poll::Pending;
        }
        if let Some(old) = self.recycle()? {
            return Poll::Ready(Ok(PoolProgress::Retired(old)));
        }
        let result = self.manager.poll_drive_owned(cx, clock, entropy);
        self.progress(result)
    }
    /// Drain only an already-force-retired epoch using its last actual sample.
    /// This does not sample/reforge time or permit fresh signatures/admissions.
    pub fn poll_retire(
        &mut self,
        cx: &mut Context<'_>,
        last: Time,
        history: &mut impl gnunet_tcp_communicator_host::history::ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<PoolProgress, OwnedFailure>> {
        if !self.retiring {
            return Poll::Ready(Err(OwnedFailure {
                session: None,
                cause: Error::Conflict.into(),
            }));
        }
        if self.budget(cx) {
            return Poll::Pending;
        }
        if let Some(old) = self.recycle()? {
            return Poll::Ready(Ok(PoolProgress::Retired(old)));
        }
        let result = self.manager.poll_step_owned(cx, last, history, entropy);
        self.progress(result)
    }
}
