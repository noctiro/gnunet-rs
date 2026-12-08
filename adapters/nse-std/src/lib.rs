//! Caller-driven native NSE host over the original CORE and PILS clients.
//! Protocol, history, proof and lease authority remain in the pure NSE owner.
#![forbid(unsafe_code)]
mod egress;
mod histogram;
mod search;
/// Actual raw8 proof persistence, OS fencing and explicit unknown recovery.
pub use gnunet_nse_proof_host as proof;
/// Foreground official configuration and shared process resources.
pub mod startup;
/// Injected source-independent statistics driver/factory ports.
pub mod statistics;
mod subscribers;
#[cfg(test)]
mod test_support;
use egress::Egress;
use gnunet_client_host::EndpointSource;
use gnunet_core_client_host::{self as core, Client as CoreClient};
use gnunet_nse::crypto::ProofBlock;
/// Original NSE domain statistics snapshot and exact ordinary metric names.
pub use gnunet_nse::metrics::{METRIC_NAMES, Metrics};
use gnunet_nse::owner::{self as pure, Alarm, PersistRequest, Retirement, Service, SignRequest};
use gnunet_pils::{
    HelloLimits, Profile,
    client::{self as pc, KeyTarget},
};
use gnunet_pils_host::client::{self as pils, Client as PilsClient};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection, SocketEvent},
    clock::{ClockSubscription, Deadline, RuntimeClock},
    credentials::UnixAccess,
    framing::Budget,
    service::{Listener, PeerAddress, ServiceOptions},
};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{
    self,
    core::{ClassOrder, Direction},
    nse::flood,
};
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use subscribers::{Event as SubscriberEvent, Subscribers};
use tokio::time::{Instant, Sleep};
const NSE_TYPES: [u16; 1] = [official::message_type::NSE_P2P_FLOOD.value()];
/// Explicit finite resource and CPU slices; protocol defaults remain15/1h/5ms.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Explicit official PILS/HELLO source profile; verification never falls back.
    pub pils_profile: Profile,
    /// At most P actual announced peers, including CORE's local loopback.
    pub peers: usize,
    /// At most S accepted subscriber streams, including those awaiting START.
    pub subscribers: usize,
    /// One through four Argon2 candidates per work lease; normal host default1.
    pub work_budget: u16,
    /// Minimum absolute-source delay between progress checkpoints; final proofs
    /// and shutdown flush immediately. This is native durability policy, not PoW delay.
    pub checkpoint_micros: u64,
    /// Maximum bytes per actual native socket syscall, nonzero.
    pub io_slice_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            pils_profile: Profile::Reference029,
            peers: 64,
            subscribers: 32,
            work_budget: 1,
            checkpoint_micros: 1_000_000,
            io_slice_bytes: 65535,
        }
    }
}
/// Shared caller-selected process sources; no Resolver or background owner is created.
pub struct Ports {
    /// Actual CORE source on this canonical clock.
    pub core: EndpointSource,
    /// Actual PILS source on this same clock.
    pub pils: EndpointSource,
    /// Explicit canonical absolute UTC process source.
    pub clock: Arc<dyn RuntimeClock>,
}
/// Original pure identity storage remains external to movable host owners.
pub struct Instances<'a> {
    /// NSE effect brand.
    pub nse: &'a mut pure::Instance,
    /// CORE physical/peer/send brands.
    pub core: &'a mut core::Instance,
    /// PILS operation/announcement brands.
    pub pils: &'a mut pc::Instance,
}
/// Actual host cause, never relabeled as remote delivery or durable success.
#[derive(Debug)]
pub enum Error {
    /// Original protocol or bounded resource refusal.
    Protocol(ProtocolError),
    /// Original CORE/PILS CLIENT error.
    Client(gnunet_client_host::ConnectError),
    /// Canonical clock refusal.
    Clock(ProtocolError),
    /// Actual native socket cause.
    Io(io::Error),
    /// Actual fenced raw8 persistence cause.
    Backend(proof::Error),
    /// An original failure and an independent cleanup failure.
    Cleanup {
        /// Original operation failure.
        original: Box<Error>,
        /// Failure while retiring or closing the affected resources.
        cleanup: Box<Error>,
    },
}
impl Error {
    fn with_cleanup(self, cleanup: Self) -> Self {
        Self::Cleanup {
            original: Box::new(self),
            cleanup: Box::new(cleanup),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "NSE protocol: {e}"),
            Self::Client(e) => e.fmt(f),
            Self::Clock(e) => write!(f, "NSE clock: {e}"),
            Self::Io(e) => e.fmt(f),
            Self::Backend(e) => e.fmt(f),
            Self::Cleanup { original, cleanup } => {
                write!(f, "{original}; independent NSE cleanup: {cleanup}")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) | Self::Clock(e) => Some(e),
            Self::Client(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Backend(e) => Some(e),
            Self::Cleanup { original, .. } => Some(original.as_ref()),
        }
    }
}
impl From<ProtocolError> for Error {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<gnunet_client_host::ConnectError> for Error {
    fn from(e: gnunet_client_host::ConnectError) -> Self {
        Self::Client(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<proof::Error> for Error {
    fn from(e: proof::Error) -> Self {
        Self::Backend(e)
    }
}
/// Actual completed local effects, not application delivery or exact network size.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Successful validated identity activations.
    pub activations: u64,
    /// Actual canonically accepted subscriber streams admitted by access policy.
    pub accepted: u64,
    /// Actual ACL/kernel-credential rejections before framing or a pure subscriber.
    pub rejected: u64,
    /// Actual credential/resource failures on unadmitted streams, already closed.
    pub admission_failures: u64,
    /// Actual full original estimate writes.
    pub estimates: u64,
    /// Real caller-budgeted proof candidates attempted.
    pub work_calls: u64,
    /// Valid original proof discoveries.
    pub proofs: u64,
    /// Original raw8 file-sync/publication/readback completions.
    pub commits: u64,
    /// Actual naming-barrier observation, separately from successful file sync.
    /// None denotes an uninitialized report, not a successful barrier.
    pub directory_sync: Option<gnunet_native::DirectorySync>,
    /// Actual completed original round alarms.
    pub rounds: u64,
    /// Actual verified PILS signatures applied to original leases.
    pub signatures: u64,
    /// Actual full original CORE payload submissions.
    pub submissions: u64,
    /// Actual self-loopback updates.
    pub self_updates: u64,
    /// Actual admitted remote claims.
    pub remote_claims: u64,
    /// Invalid peer claims rejected without fabricated history.
    pub rejected_claims: u64,
    /// Original CORE physical MQ losses.
    pub core_losses: u64,
    /// Original PILS physical MQ losses.
    pub pils_losses: u64,
}
/// One actual bounded host action.
#[derive(Debug)]
pub enum Progress {
    /// CORE/PILS and NSE have the same actually verified identity.
    Activated([u8; 32]),
    /// Positive native input/output or original CLIENT attempt event.
    Activity,
    /// Actual physical subscriber accepted after access/credential checks.
    Accepted,
    /// This original stream was closed by access policy before framing/core use.
    AdmissionRejected {
        /// Actual original peer address; no protocol token was allocated.
        peer: PeerAddress,
    },
    /// Original unadmitted stream was closed after a credential/resource failure.
    /// The caller retains the concrete cause without stopping unrelated clients.
    AdmissionFailed {
        /// Actual original peer address.
        peer: PeerAddress,
        /// Concrete original refusal; never a fabricated peer/protocol result.
        error: Error,
    },
    /// One original subscriber was physically retired.
    SubscriberClosed,
    /// One exact original estimate fully written.
    EstimateWritten,
    /// One original pure timer advanced.
    Alarm(pure::AlarmProgress),
    /// One actual bounded Argon2 slice completed.
    Work(pure::WorkProgress),
    /// Original raw8 file-sync, publication and readback completed.
    Committed,
    /// Original service context is being retired before reactivation.
    Retired,
    /// Original backend fault remains quiescent until explicit recovery.
    BackendQuiescent,
    /// This wait's native deadline expired.
    WaitDeadline,
    /// All physical owners are permanently stopped.
    Closed,
}
#[derive(Clone, Copy)]
struct Peer<'a> {
    core: core::Peer<'a>,
    nse: pure::PeerId<'a>,
}
struct Sign<'a> {
    request: SignRequest<'a>,
    operation: pc::OperationId<'a>,
}
struct NoRandom;
impl pure::Random for NoRandom {
    fn below(&mut self, _: u32) -> Result<u32, ProtocolError> {
        Err(ProtocolError::Entropy)
    }
}
/// Bounded movable NSE composition. Each original socket/client/effect retains
/// its own pure brand; no hand-written CORE/PILS protocol appears in this layer.
pub struct Host<'a, const P: usize = 64, const S: usize = 32> {
    core: CoreClient<'a, P, P>,
    pils: PilsClient<'a, P>,
    service: Service<'a, P, S>,
    clock: Arc<dyn RuntimeClock>,
    subscription: Option<Box<dyn ClockSubscription>>,
    revision: u64,
    clock_error: Option<ProtocolError>,
    histogram: Option<histogram::Recorder>,
    store: proof::Store,
    backend_fault: bool,
    persist: Option<PersistRequest<'a>>,
    persist_at: u64,
    search: search::Search<'a>,
    memory: Vec<ProofBlock>,
    proof_blocks: usize,
    limits: Limits,
    options: ServiceOptions,
    unix: UnixAccess,
    peers: Vec<Peer<'a>>,
    signs: Vec<Sign<'a>>,
    egress: Egress<'a, P>,
    subscribers: Subscribers<'a>,
    pils_identity: Option<pc::Identity<'a>>,
    core_local: Option<core::Peer<'a>>,
    barrier: Option<Retirement<'a>>,
    waiting_sign: Option<SignRequest<'a>>,
    alarm: Option<Alarm<'a>>,
    sleep: Option<Pin<Box<Deadline>>>,
    wait: Option<Pin<Box<Sleep>>>,
    cursor: usize,
    yield_due: bool,
    listener_cursor: usize,
    accept: AcceptState,
    closed: bool,
    report: Report,
}
fn reserve<T>(capacity: usize) -> Result<Vec<T>, ProtocolError> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity)
        .map_err(|_| ProtocolError::Capacity)?;
    Ok(v)
}
fn proof_scratch(
    memory: &mut Vec<ProofBlock>,
    blocks: usize,
) -> Result<&mut [ProofBlock], ProtocolError> {
    if blocks > memory.len() {
        memory
            .try_reserve_exact(blocks - memory.len())
            .map_err(|_| ProtocolError::Capacity)?;
        memory.resize_with(blocks, ProofBlock::default);
    }
    Ok(&mut memory[..blocks])
}
impl<'a, const P: usize, const S: usize> Host<'a, P, S> {
    /// Initialize the bounded runtime. Subscriber and proof storage grow on demand.
    /// Sources must share the supplied clock; construction starts no background work.
    pub fn new(
        instances: Instances<'a>,
        ports: Ports,
        config: pure::Config,
        limits: Limits,
        options: ServiceOptions,
        store: proof::Store,
    ) -> Result<Self, Error> {
        Self::new_with_access(
            instances,
            ports,
            config,
            limits,
            options,
            UnixAccess::default(),
            store,
        )
    }
    /// Construct the same original bounded owners with explicit shared runtime
    /// Unix kernel-credential policy. Checks precede per-MQ framing and pure START
    /// admission; UID precedence is implemented by UnixAccess itself.
    pub fn new_with_access(
        instances: Instances<'a>,
        ports: Ports,
        config: pure::Config,
        limits: Limits,
        options: ServiceOptions,
        unix: UnixAccess,
        store: proof::Store,
    ) -> Result<Self, Error> {
        if P == 0
            || limits.peers == 0
            || limits.peers > P
            || limits.subscribers > S
            || limits.work_budget == 0
            || limits.work_budget > 4
            || limits.io_slice_bytes == 0
        {
            return Err(ProtocolError::Capacity.into());
        }
        if !Arc::ptr_eq(&ports.core.clock(), &ports.clock)
            || !Arc::ptr_eq(&ports.pils.clock(), &ports.clock)
        {
            return Err(ProtocolError::Conflict.into());
        }
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
        let proof_blocks = config.work_bits.memory_blocks();
        let mut service = Service::new(instances.nse, config)?;
        let barrier = Some(service.begin_identity_change()?);
        let core = CoreClient::new(
            instances.core,
            ports.core,
            if cfg!(target_endian = "little") {
                ClassOrder::Little
            } else {
                ClassOrder::Big
            },
            0,
            &NSE_TYPES,
            core::Limits {
                sends: P,
                source_bytes: P
                    .checked_mul(flood::MESSAGE_LEN)
                    .ok_or(ProtocolError::Capacity)?,
                output: Budget {
                    frames: P
                        .checked_mul(2)
                        .and_then(|p| p.checked_add(1))
                        .ok_or(ProtocolError::Capacity)?,
                    bytes: 65535_usize.max(P.checked_mul(256).ok_or(ProtocolError::Capacity)?),
                },
                io_slice_bytes: limits.io_slice_bytes,
                ..core::Limits::default()
            },
        )?;
        let pils = PilsClient::new(
            instances.pils,
            ports.pils,
            limits.pils_profile,
            pils::Limits {
                pending_operations: P,
                io_slice_bytes: limits.io_slice_bytes,
                ..pils::Limits::default()
            },
            HelloLimits {
                maximum_input_bytes: 65535,
                maximum_address_bytes: 65535,
                maximum_addresses: 128,
            },
        )?;
        Ok(Self {
            core,
            pils,
            service,
            clock: ports.clock,
            subscription: Some(subscription),
            revision: 0,
            clock_error: None,
            histogram: None,
            store,
            backend_fault: false,
            persist: None,
            persist_at: 0,
            search: search::Search::default(),
            memory: Vec::new(),
            proof_blocks,
            limits,
            options,
            unix,
            peers: reserve(limits.peers)?,
            signs: reserve(P)?,
            egress: Egress::new()?,
            subscribers: Subscribers::new(limits.subscribers)?,
            pils_identity: None,
            core_local: None,
            barrier,
            waiting_sign: None,
            alarm: None,
            sleep: None,
            wait: None,
            cursor: 0,
            yield_due: true,
            listener_cursor: 0,
            accept: AcceptState::default(),
            closed: false,
            report: Report::default(),
        })
    }
    /// Actual verified identity only while the pure service context is active.
    #[must_use]
    pub fn identity(&self) -> Option<[u8; 32]> {
        self.service.identity()
    }
    /// Actual live NSE peer count, including CORE's self-loopback entry.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.service.peer_count()
    }
    /// Counts of submitted signatures and sends, pending signing and send
    /// work, and the selected absolute alarm.
    #[must_use]
    pub fn pending_effects(&self) -> (usize, usize, bool, bool, Option<u64>) {
        (
            self.signs.len(),
            self.egress.len(),
            self.waiting_sign.is_some(),
            self.service.has_transmission(),
            self.alarm.map(|a| a.deadline()),
        )
    }
    /// Completed local effect counters.
    #[must_use]
    pub const fn report(&self) -> Report {
        let mut report = self.report;
        report.directory_sync = Some(self.store.directory_sync());
        report
    }
    /// Read actual unique-Service metric coordinates without native activity,
    /// hashing, clock sampling or a new statistics publisher.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.service.metrics()
    }

    fn now(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Error>> {
        if let Some(error) = self.clock_error {
            return Poll::Ready(Err(Error::Clock(error)));
        }
        let result = self.poll_now(cx);
        if let Poll::Ready(Err(Error::Clock(error))) = &result {
            self.clock_error = Some(*error);
        }
        result
    }
    fn poll_now(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Error>> {
        let sub = self.subscription.as_mut().ok_or(ProtocolError::Closed)?;
        match sub.poll_changed(cx, self.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Clock(e))),
            Poll::Ready(Ok(s)) => self.revision = s.revision,
            Poll::Pending => {}
        }
        let sample = self.clock.sample().map_err(Error::Clock)?;
        match sub.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(Error::Clock(e))),
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => {
                self.revision = sample.revision;
                Poll::Ready(Ok(sample.now.as_micros()))
            }
        }
    }
    /// Re-reserve a refused canonical-clock listener and resume pending work.
    pub fn recover_clock(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if self.clock_error.is_none() {
            return Err(ProtocolError::NotReady.into());
        }
        self.subscription = None;
        self.subscription = Some(self.clock.subscribe().map_err(Error::Clock)?);
        self.clock_error = None;
        self.sleep = None;
        Ok(())
    }
    fn close_subscribers(&mut self) {
        if self.subscribers.close_all(&mut self.service) {
            self.accept.client_closed();
        }
    }
    fn cancel_signs(&mut self, peer: Option<pure::PeerId<'a>>) -> Result<(), Error> {
        let mut i = 0;
        while i < self.signs.len() {
            if peer.is_none_or(|p| self.signs[i].request.peer() == p) {
                let sign = self.signs.remove(i);
                self.pils.cancel(sign.operation)?;
                let _cancelled = self.service.cancel_sign(&sign.request);
            } else {
                i += 1;
            }
        }
        if self
            .waiting_sign
            .is_some_and(|r| peer.is_none_or(|p| r.peer() == p))
        {
            self.waiting_sign = None;
        }
        Ok(())
    }
    fn retire_identity(&mut self) -> Result<(), Error> {
        if self.barrier.is_none() {
            self.barrier = Some(self.service.begin_identity_change()?);
        }
        self.search.retire();
        if self.core.epoch().is_some() {
            match self.core.reconnect() {
                Ok(_) | Err(core::Error::Protocol(ProtocolError::Conflict)) => {}
                Err(e) => return Err(e.into()),
            }
        }
        self.cancel_signs(None)?;
        self.close_subscribers();
        self.service.core_lost();
        self.peers.clear();
        self.core_local = None;
        self.waiting_sign = None;
        self.alarm = None;
        self.sleep = None;
        Ok(())
    }
    fn fail_backend(&mut self, error: proof::Error) -> Error {
        self.backend_fault = true;
        let original = Error::Backend(error);
        match self.retire_identity() {
            Ok(()) => original,
            Err(cleanup) => original.with_cleanup(cleanup),
        }
    }
    fn activate(&mut self, now: u64) -> Result<Option<Progress>, Error> {
        if self.backend_fault || !self.search.ready_for_work() || !self.store.quiescent()? {
            return Ok(None);
        }
        let (Some(identity), Some(local), Some(barrier)) =
            (self.pils_identity, self.core_local, self.barrier.as_ref())
        else {
            return Ok(None);
        };
        let key = *identity.peer().as_bytes();
        if key != local.identity().0 {
            return Ok(None);
        }
        let saved = self.store.loaded()?;
        let memory = proof_scratch(
            &mut self.memory,
            if saved.is_some() {
                self.proof_blocks
            } else {
                0
            },
        )?;
        self.service
            .finish_identity_change_from_saved(barrier, key, saved, now, memory)?;
        self.barrier = None;
        self.report.activations = self.report.activations.saturating_add(1);
        Ok(Some(Progress::Activated(key)))
    }
    fn connect_peer(
        &mut self,
        epoch: core::ConnectionEpoch<'a>,
        peer: core::Peer<'a>,
    ) -> Result<(), Error> {
        if peer.epoch() != epoch {
            return Err(ProtocolError::Stale.into());
        }
        if self.peers.len() >= self.limits.peers {
            return Err(ProtocolError::Capacity.into());
        }
        if self.peers.iter().any(|p| p.core == peer) {
            return Err(ProtocolError::Conflict.into());
        }
        let nse = self.service.connect_peer(peer.identity().0)?;
        self.peers.push(Peer { core: peer, nse });
        Ok(())
    }
    fn handle_core(&mut self, progress: core::Progress<'a>, now: u64) -> Result<Progress, Error> {
        match progress {
            core::Progress::Inbound { epoch, event } => match event {
                core::Inbound::Ready { local, .. } => {
                    if self
                        .pils_identity
                        .is_some_and(|p| *p.peer().as_bytes() != local.identity().0)
                    {
                        self.retire_identity()?;
                        return Ok(Progress::Retired);
                    }
                    self.core_local = Some(local);
                    self.connect_peer(epoch, local)?;
                }
                core::Inbound::Connected(peer) => self.connect_peer(epoch, peer)?,
                core::Inbound::Disconnected(peer) => {
                    if let Some(i) = self
                        .peers
                        .iter()
                        .position(|p| p.core == peer && p.core.epoch() == epoch)
                    {
                        let p = self.peers.remove(i);
                        self.cancel_signs(Some(p.nse))?;
                        self.service.disconnect_peer(p.nse)?;
                    }
                }
                core::Inbound::Traffic {
                    connection: Some(peer),
                    direction: Direction::Inbound,
                    traffic: core::OwnedTraffic::Full(bytes),
                    ..
                } => {
                    if let Some(p) = self
                        .peers
                        .iter()
                        .find(|p| p.core == peer && p.core.epoch() == epoch)
                    {
                        let bytes = bytes.as_ref();
                        if let Some(histogram) = self.histogram.as_mut()
                            && self.service.identity().is_some()
                            && bytes.len() == flood::MESSAGE_LEN
                            && official::MessageHeader::decode(bytes).is_ok_and(|header| {
                                header.size() == flood::MESSAGE_LEN
                                    && header.message_type()
                                        == official::message_type::NSE_P2P_FLOOD
                            })
                        {
                            histogram.receive(now);
                        }
                        let memory = proof_scratch(&mut self.memory, self.proof_blocks)?;
                        match self.service.receive(p.nse, bytes, memory) {
                            Ok(pure::Received::SelfUpdate) => {
                                self.report.self_updates =
                                    self.report.self_updates.saturating_add(1)
                            }
                            Ok(pure::Received::Better | pure::Received::Carryover) => {
                                self.report.remote_claims =
                                    self.report.remote_claims.saturating_add(1)
                            }
                            Ok(_) => {}
                            Err(
                                ProtocolError::Authentication
                                | ProtocolError::Malformed
                                | ProtocolError::Truncated
                                | ProtocolError::InvalidInput
                                | ProtocolError::Unsupported,
                            ) => {
                                self.report.rejected_claims =
                                    self.report.rejected_claims.saturating_add(1)
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                _ => {}
            },
            core::Progress::Finished(finished) => {
                let (payload, completion) = finished.into_parts();
                let send = payload.send();
                if self
                    .egress
                    .finish(&mut self.service, send, completion.outcome)?
                {
                    self.report.submissions = self.report.submissions.saturating_add(1);
                }
            }
            core::Progress::Lost { .. } => {
                self.report.core_losses = self.report.core_losses.saturating_add(1);
                self.cancel_signs(None)?;
                self.service.core_lost();
                self.peers.clear();
                self.core_local = None;
                self.alarm = None;
                self.sleep = None;
            }
            core::Progress::Capacity(_) => {
                let _retired = self.core.reconnect()?;
                self.cancel_signs(None)?;
                self.service.core_lost();
                self.peers.clear();
                self.core_local = None;
            }
            core::Progress::Closed => return Err(ProtocolError::Closed.into()),
            _ => {}
        }
        Ok(Progress::Activity)
    }
    fn handle_pils(&mut self, progress: pils::Progress<'a, P>) -> Result<Progress, Error> {
        match progress {
            pils::Progress::Inbound(pc::Inbound::Identity { identity, .. }) => {
                let changed = self
                    .pils_identity
                    .is_some_and(|old| old.peer() != identity.peer());
                self.pils_identity = Some(identity);
                if changed
                    || self
                        .core_local
                        .is_some_and(|p| p.identity().0 != *identity.peer().as_bytes())
                {
                    self.retire_identity()?;
                    return Ok(Progress::Retired);
                }
            }
            pils::Progress::Inbound(pc::Inbound::Complete(completion)) => {
                if let Some(i) = self
                    .signs
                    .iter()
                    .position(|s| s.operation == completion.operation())
                {
                    let sign = self.signs.remove(i);
                    match completion {
                        pc::Completion::Signature {
                            peer, signature, ..
                        } => match self.service.signed(
                            &sign.request,
                            *peer.as_bytes(),
                            *signature.as_bytes(),
                        ) {
                            Ok(()) => {
                                self.report.signatures = self.report.signatures.saturating_add(1)
                            }
                            Err(ProtocolError::Stale | ProtocolError::Cancelled) => {}
                            Err(e) => return Err(e.into()),
                        },
                        _ => {
                            self.retire_identity()?;
                            return Err(ProtocolError::Authentication.into());
                        }
                    }
                }
            }
            pils::Progress::Lost { .. } => {
                self.report.pils_losses = self.report.pils_losses.saturating_add(1);
                self.pils_identity = None;
                self.retire_identity()?;
                return Ok(Progress::Retired);
            }
            pils::Progress::Closed => return Err(ProtocolError::Closed.into()),
            _ => {}
        }
        Ok(Progress::Activity)
    }
    fn poll_core(&mut self, cx: &mut Context<'_>, now: u64) -> Poll<Result<Progress, Error>> {
        let result = {
            let mut drive = std::pin::pin!(self.core.drive(None));
            drive.as_mut().poll(cx)
        };
        match result {
            Poll::Ready(Ok(p)) => Poll::Ready(self.handle_core(p, now)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_pils(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        let result = {
            let mut drive = std::pin::pin!(self.pils.drive(None));
            drive.as_mut().poll(cx)
        };
        match result {
            Poll::Ready(Ok(p)) => Poll::Ready(self.handle_pils(p)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_subscribers(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        self.subscribers
            .poll(cx, &mut self.service, self.options.tolerant)
            .map(|result| {
                Ok(match result? {
                    SubscriberEvent::Activity => Progress::Activity,
                    SubscriberEvent::Closed => {
                        self.accept.client_closed();
                        Progress::SubscriberClosed
                    }
                    SubscriberEvent::EstimateWritten => {
                        self.report.estimates = self.report.estimates.saturating_add(1);
                        Progress::EstimateWritten
                    }
                })
            })
    }
    /// Admit one actual canonically initialized stream. Original diagnostics are
    /// observed first; ACL/kernel credentials and all framing allocation precede
    /// any pure subscriber or START. A false/error result closes that exact
    /// unadmitted stream and does not resume an EMFILE-suspended listener.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(SocketEvent),
    ) -> Result<bool, Error> {
        let (connection, peer, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(SocketEvent::Diagnostic(diagnostic));
        }
        let result = (|| -> Result<bool, Error> {
            if self.closed {
                return Err(ProtocolError::Closed.into());
            }
            let allowed = match peer {
                PeerAddress::Unix => self.unix.allows(&connection)?,
                PeerAddress::Tcp(address) => self.options.access.allows(address.ip()),
            };
            if !allowed {
                drop(connection);
                self.report.rejected = self.report.rejected.saturating_add(1);
                return Ok(false);
            }
            self.subscribers
                .attach(connection, self.limits.io_slice_bytes)?;
            self.report.accepted = self.report.accepted.saturating_add(1);
            Ok(true)
        })();
        if result.is_err() {
            self.report.admission_failures = self.report.admission_failures.saturating_add(1);
        }
        result
    }
    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
    ) -> Poll<Result<Progress, Error>> {
        if !self.accept.ready() {
            return Poll::Pending;
        }
        if self.subscribers.is_full() {
            return Poll::Pending;
        }
        for offset in 0..listeners.len() {
            let i = (self.listener_cursor + offset) % listeners.len();
            match listeners[i].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => {
                    observe(self.accept.failed(e));
                    self.listener_cursor = (i + 1) % listeners.len();
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(accepted)) => {
                    let peer = accepted.peer();
                    self.listener_cursor = (i + 1) % listeners.len();
                    return Poll::Ready(Ok(match self.admit(accepted, observe) {
                        Ok(true) => Progress::Accepted,
                        Ok(false) => Progress::AdmissionRejected { peer },
                        Err(error) => Progress::AdmissionFailed { peer, error },
                    }));
                }
            }
        }
        Poll::Pending
    }
    fn effects(&mut self, now: u64, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        match self.activate(now) {
            Ok(Some(progress)) => return Poll::Ready(Ok(progress)),
            Ok(None) => {}
            Err(Error::Backend(error)) => return Poll::Ready(Err(self.fail_backend(error))),
            Err(error) => return Poll::Ready(Err(error)),
        }
        if self
            .service
            .admit_notification(now, |notification| self.subscribers.queue(notification))?
            .is_some()
        {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.service.identity().is_none() {
            return self.poll_search(cx);
        }
        if self.persist.is_none() && now >= self.persist_at {
            self.persist = self.service.next_persist()?;
        }
        if let Some(request) = self.persist {
            match self.store.commit(*request.bytes()) {
                Ok(()) => {
                    self.service.persisted(&request, Ok(()))?;
                    self.persist = None;
                    self.persist_at = now.saturating_add(self.limits.checkpoint_micros);
                    self.report.commits = self.report.commits.saturating_add(1);
                    return Poll::Ready(Ok(Progress::Committed));
                }
                Err(error) => return Poll::Ready(Err(self.fail_backend(error))),
            }
        }
        if self.waiting_sign.is_none() && self.signs.len() < P {
            self.waiting_sign = self.service.next_sign()?;
        }
        if let Some(request) = self.waiting_sign {
            let identity = self.pils_identity.ok_or(ProtocolError::NotReady)?;
            match self
                .pils
                .sign(&request.payload()?, KeyTarget::Exact(identity))
            {
                Ok(operation) => {
                    self.signs.push(Sign { request, operation });
                    self.waiting_sign = None;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Err(pils::Error::Protocol(ProtocolError::Capacity | ProtocolError::WouldBlock)) => {
                }
                Err(error) => return Poll::Ready(Err(error.into())),
            }
        }
        if self
            .egress
            .offer(&mut self.service, &mut self.core, &self.peers)?
        {
            return Poll::Ready(Ok(Progress::Activity));
        }
        let selected = self.service.next_alarm(now, &mut NoRandom)?;
        if self.alarm != selected {
            self.alarm = selected;
            self.sleep = None;
        }
        if let Some(alarm) = self.alarm {
            if now >= alarm.deadline() {
                let progress = self.service.alarm_fired(&alarm, now)?;
                if progress == pure::AlarmProgress::Round {
                    self.report.rounds = self.report.rounds.saturating_add(1);
                }
                self.alarm = None;
                self.sleep = None;
                return Poll::Ready(Ok(Progress::Alarm(progress)));
            }
            if self.sleep.is_none() {
                self.sleep = Some(Box::pin(
                    Deadline::at(
                        self.clock.clone(),
                        gnunet_types::AbsoluteTime::from_micros(alarm.deadline()),
                    )
                    .map_err(Error::Clock)?,
                ));
            }
            match self
                .sleep
                .as_mut()
                .ok_or(ProtocolError::NotReady)?
                .as_mut()
                .poll(cx)
            {
                Poll::Ready(Ok(())) => {
                    self.sleep = None;
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Err(error)) => {
                    self.clock_error = Some(error);
                    return Poll::Ready(Err(Error::Clock(error)));
                }
                Poll::Pending => {}
            }
        }
        self.poll_search(cx)
    }

    fn poll_search(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        let result = self.search.poll_result(cx, || {
            self.clock
                .sample()
                .inspect_err(|error| self.clock_error = Some(*error))
                .map(|sample| sample.now.as_micros())
                .map_err(Error::Clock)
        });
        if let Poll::Ready(result) = result {
            let (evaluated, at) = result?;
            let progress = self
                .service
                .complete_work(&evaluated.request, evaluated.work, at)?;
            self.report.work_calls = self.report.work_calls.saturating_add(1);
            if matches!(progress, pure::WorkProgress::Found(_)) {
                self.persist_at = at;
                self.report.proofs = self.report.proofs.saturating_add(1);
            }
            if progress != pure::WorkProgress::More {
                self.search.retire();
            }
            return Poll::Ready(Ok(Progress::Work(progress)));
        }
        if self.search.ready_for_work()
            && let Some(request) = self.service.work_request()
        {
            let batch = self
                .service
                .prepare_work(&request, self.limits.work_budget)?;
            self.search.submit(request, batch)?;
            return Poll::Ready(Ok(Progress::Activity));
        }
        Poll::Pending
    }

    /// Explicitly settle the original unknown raw8 commit before reactivation.
    /// The original pure identity barrier remains in place throughout recovery.
    pub fn recover_backend(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if !self.backend_fault {
            return Err(ProtocolError::NotReady.into());
        }
        let _settled = self.store.recover()?;
        let _saved = self.store.loaded()?;
        self.persist = None;
        self.backend_fault = false;
        Ok(())
    }
    /// Join the original proof worker, close physical streams and flush the proof store.
    pub fn close(&mut self) -> Result<(), Error> {
        let search_closed = self.search.stop().map_err(Error::from);
        self.close_sources(search_closed)
    }

    fn close_sources(&mut self, search_closed: Result<(), Error>) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        let core_closed = self.core.close();
        let _pils = self.pils.close();
        self.close_subscribers();
        self.subscription = None;
        self.sleep = None;
        self.wait = None;
        // Permanent closure is set before a fallible flush, so Drop cannot replay
        // a failed original native commit after this close attempt returns.
        self.closed = true;
        self.egress.close();
        let flush = (|| {
            if self.backend_fault {
                return Ok(());
            }
            if self.persist.is_none() {
                self.persist = self.service.next_persist()?;
            }
            if let Some(request) = self.persist {
                self.store.commit(*request.bytes())?;
                self.service.persisted(&request, Ok(()))?;
                self.persist = None;
                self.report.commits = self.report.commits.saturating_add(1);
            }
            Ok::<_, Error>(())
        })();
        self.service.close();
        [
            core_closed.map(|_| ()).map_err(Error::from),
            search_closed,
            flush,
        ]
        .into_iter()
        .filter_map(Result::err)
        .reduce(Error::with_cleanup)
        .map_or(Ok(()), Err)
    }
    fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
        deadline: Option<Instant>,
    ) -> Poll<Result<Progress, Error>> {
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        let retirement = self.search.poll_retirement(cx)?;
        let now = match self.now(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(now) => now?,
        };
        if self.backend_fault && retirement.is_ready() {
            return Poll::Ready(Ok(Progress::BackendQuiescent));
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if !self.backend_fault {
            for offset in 0..5 {
                let group = (self.cursor + offset) % 5;
                let result = match group {
                    0 => self.poll_core(cx, now),
                    1 => self.poll_pils(cx),
                    2 => self.poll_subscribers(cx),
                    3 => self.poll_accept(cx, listeners, observe),
                    _ => self.effects(now, cx),
                };
                if result.is_ready() {
                    self.cursor = (group + 1) % 5;
                    return result;
                }
            }
        }
        if let Some(deadline) = deadline {
            let timer = self
                .wait
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
            timer.as_mut().reset(deadline);
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Ok(Progress::WaitDeadline));
            }
        }
        Poll::Pending
    }
    /// Drive one bounded native action. Dropping the future preserves all original
    /// physical streams, pure leases, backend outcomes and partial cursors.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
        deadline: Option<Instant>,
    ) -> Result<Progress, Error> {
        poll_fn(|cx| {
            // This scheduling state belongs to the Host, so a containing owner
            // may drop/recreate a singly-polled drive without restarting its
            // yield forever. Pending here consumes no original effect/event.
            if self.yield_due {
                self.yield_due = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let result = self.poll_drive(cx, listeners, observe, deadline);
            if result.is_ready() {
                self.yield_due = true;
            }
            result
        })
        .await
    }
}
impl<const P: usize, const S: usize> Drop for Host<'_, P, S> {
    fn drop(&mut self) {
        self.search.retire();
        let _closed = self.close_sources(Ok(()));
    }
}
