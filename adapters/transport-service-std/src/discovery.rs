//! Actual external PEERSTORE discovery. This is a cache of dial candidates, never
//! communicator authentication or an authenticated remote endpoint. One general
//! iterator MQ and bounded per-peer monitor MQs are driven by the caller. A
//! visit adopts a monitor scope but never creates a socket, task or thread.
mod cache;
mod monitors;
mod observations;
mod peers;
mod record;
mod rounds;
mod scheduler;

use crate::time::{Bounds, Clock};
use cache::Candidates;
use gnunet_hello::{SignatureCoverage, SignatureProfile};
/// Original endpoint/native failure. No cache result fabricates service success.
pub use gnunet_peerstore_client_host::Error;
use gnunet_peerstore_client_host::{
    Client, EndpointSource, Epoch, Instance, Kind, Limits as NativeLimits, Operation, Outcome,
    Progress, RecordPhase,
};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_transport::PeerId;
use gnunet_transport_host::discovery::{AddressSource, Visit, VisitControl};
use gnunet_types::Error as ProtocolError;
use monitors::Monitors;
use peers::Peers;
use record::Held;
use std::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// Public ordinary HELLO record namespace (not the signed-own-address record).
pub const HELLO_SUBSYSTEM: &[u8] = b"peerstore";
/// `GNUNET_PEERSTORE_HELLO_KEY` from the pinned public header.
pub const HELLO_KEY: &[u8] = b"peerstore-peer-hello-uri";
/// Public successful-validation URL cache namespace.
pub const URL_SUBSYSTEM: &[u8] = b"transport";
/// `GNUNET_PEERSTORE_TRANSPORT_URLADDRESS_KEY`; values have one final NUL.
pub const URL_KEY: &[u8] = b"transport-communicator-url";
/// Explicit local budgets, separate from official record expiration.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum simultaneously desired peers, exactly the monitor Instance count.
    pub peers: usize,
    /// Maximum retained candidate metadata rows across all peers.
    pub cache_records: usize,
    /// Sum of actual allocated address byte capacities, excluding candidate metadata.
    pub cache_bytes: usize,
    /// Maximum native communicator address bytes, excluding final NUL.
    pub address_bytes: usize,
    /// Complete HELLO value and per-monitor normalization byte cap.
    pub hello_bytes: usize,
    /// Canonical address count cap for the existing bounded HELLO parser.
    pub hello_addresses: usize,
    /// Maximum HELLO addresses ingested from one retained record per poll.
    pub record_quantum: NonZeroUsize,
    /// Maximum actual native progress events per poll, with round-robin sources.
    pub io_quantum: NonZeroUsize,
    /// Original read-only iterator lifetime; a failed round is not a cache miss.
    pub query_lifetime: Duration,
    /// Interval between fresh successful URL scans; each has its own original RID.
    pub query_refresh: Duration,
    /// Original monitor lifetime; renewal is a fresh operation and actual SYNC.
    pub monitor_lifetime: Duration,
    /// Retire a peer intent not visited by the application within this native interval.
    /// New visits renew demand only, never an existing query/frame/source deadline.
    pub idle: Duration,
    /// Fixed source admission-to-first-complete-record/SYNC/END native bound.
    pub initialization: Duration,
    /// First partial read/write byte to that whole frame, never refreshed by bytes.
    pub partial_frame: Duration,
    /// Fresh read-only retry delay after a terminal round; no expired RID replay.
    pub retry: Duration,
    /// Finite grace for original cancelled iterator suffix/STOP retirement.
    pub retirement: Duration,
    /// Explicit upstream HELLO signature build profile; no fallback guessing.
    pub signature_profile: SignatureProfile,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            peers: 16,
            cache_records: 256,
            cache_bytes: 256 * 1024,
            address_bytes: 4096,
            hello_bytes: 65535,
            hello_addresses: 256,
            record_quantum: NonZeroUsize::new(16).unwrap_or(NonZeroUsize::MIN),
            io_quantum: NonZeroUsize::new(8).unwrap_or(NonZeroUsize::MIN),
            query_lifetime: Duration::from_secs(30),
            query_refresh: Duration::from_secs(60),
            monitor_lifetime: Duration::from_secs(300),
            idle: Duration::from_secs(600),
            initialization: Duration::from_secs(10),
            partial_frame: Duration::from_secs(5),
            retry: Duration::from_secs(1),
            retirement: Duration::from_secs(5),
            signature_profile: SignatureProfile::Gnunet029,
        }
    }
}
impl Limits {
    fn validate(self, native: NativeLimits, monitors: usize) -> Result<(), ProtocolError> {
        if self.peers == 0
            || self.peers != monitors
            || native.operations < self.peers
            || self.cache_records == 0
            || self.cache_bytes < self.address_bytes
            || self.address_bytes == 0
            || self.hello_bytes < gnunet_hello::MESSAGE_FIXED_LEN
            || self.hello_bytes > native.frame_bytes
            || self.hello_addresses == 0
            || self.query_lifetime.is_zero()
            || self.query_refresh.is_zero()
            || self.monitor_lifetime.is_zero()
            || self.idle.is_zero()
            || self.initialization.is_zero()
            || self.partial_frame.is_zero()
            || self.retry.is_zero()
            || self.retirement.is_zero()
        {
            return Err(ProtocolError::InvalidInput);
        }
        // Retain at most one frame per source and one normalized set per monitor.
        self.peers
            .checked_add(1)
            .and_then(|n| n.checked_mul(native.frame_bytes))
            .and_then(|n| n.checked_add(self.peers.checked_mul(self.hello_bytes)?))
            .ok_or(ProtocolError::Overflow)?;
        for d in [
            self.query_lifetime,
            self.query_refresh,
            self.monitor_lifetime,
            self.idle,
            self.initialization,
            self.partial_frame,
            self.retry,
            self.retirement,
        ] {
            let us = u64::try_from(d.as_micros()).map_err(|_| ProtocolError::Overflow)?;
            if us == 0 || us == u64::MAX {
                return Err(ProtocolError::InvalidInput);
            }
            Instant::now()
                .checked_add(d)
                .ok_or(ProtocolError::Overflow)?;
        }
        Ok(())
    }
}
/// Which real original MQ supplied an observation. A peer is a requested cache
/// selector, not a claim that this source authenticated that remote peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    /// Shared general iterator MQ.
    Queries,
    /// Dedicated HELLO monitor MQ for this desired peer.
    Monitor(PeerId),
}
/// Provenance of a retained public candidate; never a dial authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provenance<'id> {
    /// Actual transport URL cache response, with no signature claim.
    Url {
        /// Original iterator.
        operation: Operation<'id>,
        /// Actual source epoch.
        epoch: Epoch<'id>,
    },
    /// Actual ordinary HELLO record, signature checked under the configured
    /// build profile. Normal v0.29.1 covers metadata, not its address list.
    Hello {
        /// Original monitor intent.
        operation: Operation<'id>,
        /// Actual source epoch.
        epoch: Epoch<'id>,
        /// Precisely the fields covered by the signature.
        coverage: SignatureCoverage,
        /// Actual initial/live phase on that original MQ.
        phase: RecordPhase,
    },
}
/// Borrowed candidate metadata, independent of application/transport success.
#[derive(Clone, Copy, Debug)]
pub struct CandidateView<'a, 'id> {
    /// Claimed expected peer.
    pub peer: PeerId,
    /// Native `prefix-body` address, without a wire NUL.
    pub address: &'a [u8],
    /// UTC validity from the actual record/HELLO intersection.
    pub expires: u64,
    /// Original input provenance.
    pub provenance: Provenance<'id>,
}
/// Original facts and explicit local capacity/refusal. Record payloads are not
/// logged or cloned by this layer. Callbacks run after native drive borrows end.
pub enum Event<'id> {
    /// Actual SDK observation, including original errors/exposure/credit writes.
    Native {
        /// Original source role.
        source: Source,
        /// Exact original SDK event (records use `Record` below).
        progress: Progress<'id>,
    },
    /// Actual retained RECORD, before cache ingestion; not a new network source.
    Record {
        /// Original source.
        source: Source,
        /// Original operation.
        operation: Operation<'id>,
        /// Actual source epoch.
        epoch: Epoch<'id>,
        /// Actual original iterator/initial/live phase.
        phase: RecordPhase,
        /// Complete original retained wire bytes.
        bytes: usize,
    },
    /// A cache limit or failed allocation retains the record without granting NEXT.
    Blocked {
        /// Original source.
        source: Source,
        /// Original record operation.
        operation: Operation<'id>,
    },
    /// Invalid/expired/permanently over-policy input was consumed, without
    /// certifying a complete cache pass if a local policy limit was exceeded.
    Rejected {
        /// Original source.
        source: Source,
        /// Original operation.
        operation: Operation<'id>,
        /// Exact classified local refusal.
        reason: ProtocolError,
    },
    /// Actual native hard bound caused original physical source retirement first.
    NativeDeadline {
        /// Source stopped, not a synthetic empty result.
        source: Source,
    },
    /// Original per-peer intents and sources have actually retired locally.
    Retired {
        /// Requested peer.
        peer: PeerId,
    },
    /// Every explicit source is physically closed; no remote revoke ACK exists.
    Closed,
    /// An independent cleanup failure; all other sources are still attempted.
    Cleanup {
        /// Original source.
        source: Source,
        /// Original SDK failure.
        error: Error,
    },
}
/// One bounded caller-driven scheduling observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Some real source/cache/lifecycle progress occurred.
    Progress,
    /// Caller wait elapsed, without terminating original operations.
    WaitDeadline,
    /// Permanently closed after physical cleanup.
    Closed,
}
#[derive(Clone, Copy)]
struct Round<'id> {
    operation: Operation<'id>,
    bounds: Bounds,
    initial: Option<Instant>,
    terminal: bool,
    retiring: bool,
    cancel_sent: bool,
    retire_hard: Option<Instant>,
}

impl Round<'_> {
    fn hard(self) -> Option<Instant> {
        if self.retiring {
            self.retire_hard
        } else {
            minimum(Some(self.bounds.hard), self.initial)
        }
    }
}

#[derive(Default)]
struct Guard {
    read_partial: Option<Instant>,
    write_partial: Option<Instant>,
    allocation_retry: Option<Instant>,
}
impl Guard {
    fn hard(&self) -> Option<Instant> {
        minimum(self.read_partial, self.write_partial)
    }
    fn complete(&mut self) {
        self.read_partial = None;
        self.allocation_retry = None;
    }
    fn progress(
        &mut self,
        p: &Progress<'_>,
        partial: Duration,
        retry: Duration,
    ) -> Result<(), ProtocolError> {
        match p {
            Progress::Activity {
                read_bytes,
                written_bytes,
                ..
            } => {
                if *read_bytes != 0 && self.read_partial.is_none() {
                    self.read_partial = Some(
                        Instant::now()
                            .checked_add(partial)
                            .ok_or(ProtocolError::Overflow)?,
                    );
                }
                if *written_bytes != 0 && self.write_partial.is_none() {
                    self.write_partial = Some(
                        Instant::now()
                            .checked_add(partial)
                            .ok_or(ProtocolError::Overflow)?,
                    );
                }
            }
            Progress::Written { .. } => self.write_partial = None,
            Progress::Completed {
                outcome: Outcome::Local { .. },
                ..
            } => {}
            Progress::Record(_) | Progress::Sync { .. } | Progress::Completed { .. } => {
                self.complete()
            }
            Progress::Ignored(_) => {
                self.read_partial = None;
                self.allocation_retry = None;
            }
            Progress::Capacity(_) => {
                self.read_partial = None;
                self.allocation_retry = Some(
                    Instant::now()
                        .checked_add(retry)
                        .ok_or(ProtocolError::Overflow)?,
                );
            }
            Progress::Lost { .. } => *self = Self::default(),
            _ => {}
        }
        Ok(())
    }
}
struct Peer<'id> {
    client: Option<Client<'id>>,
    peer: PeerId,
    wake: Waker,
    idle_at: Option<Instant>,
    monitor: Option<Round<'id>>,
    query: Option<Round<'id>>,
    synced: Option<Epoch<'id>>,
    query_complete: bool,
    query_incomplete: bool,
    monitor_incomplete: bool,
    held: Option<Held<'id>>,
    next_monitor: Option<(Operation<'id>, Epoch<'id>)>,
    next_query: Option<(Operation<'id>, Epoch<'id>)>,
    guard: Guard,
    retry_query: Option<Instant>,
    retry_monitor: Option<Instant>,
    retry_work: Option<Instant>,
    hard_at: Option<Instant>,
    wake_at: Option<Instant>,
}
impl<'id> Peer<'id> {
    fn is_desired(&self) -> bool {
        self.idle_at.is_some()
    }

    fn monitor_hard(&self) -> Option<Instant> {
        minimum(self.guard.hard(), self.monitor.and_then(Round::hard))
    }

    fn retire(&mut self) {
        self.idle_at = None;
        self.synced = None;
        self.query_complete = false;
        for round in [&mut self.monitor, &mut self.query].into_iter().flatten() {
            round.retiring = true;
        }
    }

    fn client(&self) -> Result<&Client<'id>, ProtocolError> {
        self.client.as_ref().ok_or(ProtocolError::Stale)
    }

    fn client_mut(&mut self) -> Result<&mut Client<'id>, ProtocolError> {
        self.client.as_mut().ok_or(ProtocolError::Stale)
    }

    fn synced_now(&self) -> bool {
        self.client.as_ref().is_some_and(|client| {
            self.synced.is_some()
                && self.synced == client.epoch()
                && self
                    .monitor
                    .is_some_and(|r| !r.retiring && client.live(r.operation))
        })
    }
}
/// Original sources and bounded address cache. All Instances outlive this owner; a slot can
/// change desired peer only after its old operations/observations retire. No
/// self-reference, leaked allocation, global ID or per-peer task is required.
pub struct Provider<'id> {
    query: Client<'id>,
    monitors: Monitors<'id>,
    peers: Peers<'id>,
    ready: ReadySlots,
    query_wake: Waker,
    clock: Clock,
    limits: Limits,
    cache: Candidates<'id>,
    query_held: Option<(PackedSlot, Held<'id>)>,
    query_guard: Guard,
    cache_wake: Option<Instant>,
    alarm: Option<Pin<Box<Sleep>>>,
    closed: bool,
    waker: Option<Waker>,
}
impl<'id> Provider<'id> {
    /// Prepare the general CLIENT and bounded monitor scopes without performing IO. `source`
    /// must use the exact same RuntimeClock Arc as the supplied stable Clock.
    /// Dedicated monitors each use one native operation slot. The general MQ
    /// uses caller native limits, with at least `limits.peers` operation slots.
    pub fn new(
        query_instance: &'id mut Instance,
        monitor_instances: &'id mut [Instance],
        source: EndpointSource,
        clock: Clock,
        native: NativeLimits,
        mut limits: Limits,
    ) -> Result<Self, Error> {
        limits.retirement = limits
            .retirement
            .min(Duration::from_micros(native.retirement_grace_micros));
        limits.validate(native, monitor_instances.len())?;
        if !Arc::ptr_eq(&source.clock(), &clock.source()) {
            return Err(ProtocolError::InvalidInput.into());
        }
        let cache = Candidates::new(limits.cache_records, limits.cache_bytes)?;
        let peers = Peers::new(limits.peers)?;
        let ready = ReadySlots::new(limits.peers.checked_add(1).ok_or(ProtocolError::Capacity)?)?;
        ready.reserve(0)?;
        let query_wake = ready.install_parked(0)?;
        let monitors = Monitors::new(monitor_instances, source.duplicate()?, native);
        let query = Client::new(query_instance, source, native)?;
        Ok(Self {
            query,
            monitors,
            peers,
            ready,
            query_wake,
            clock,
            limits,
            cache,
            query_held: None,
            query_guard: Guard::default(),
            cache_wake: None,
            alarm: None,
            closed: false,
            waker: None,
        })
    }
    fn desire(&mut self, peer: PeerId) -> Result<PackedSlot, ProtocolError> {
        if self.closed {
            return Err(ProtocolError::Closed);
        }
        let now = Instant::now();
        let idle_at = Some(
            now.checked_add(self.limits.idle)
                .ok_or(ProtocolError::Overflow)?,
        );
        let row = match self.peers.find(peer) {
            Ok(row) if self.peers[row].is_desired() => {
                self.peers[row].idle_at = idle_at;
                row
            }
            Ok(_) => return Err(ProtocolError::WouldBlock),
            Err(rank) => self.adopt_peer(peer, rank, idle_at)?,
        };
        self.peers.refresh(row, &self.query);
        Ok(row)
    }

    fn adopt_peer(
        &mut self,
        peer: PeerId,
        rank: usize,
        idle_at: Option<Instant>,
    ) -> Result<PackedSlot, ProtocolError> {
        self.peers.reserve(&self.ready)?;
        let row = self.peers.insert_reserved(rank, |slot| {
            let wake = self.ready.install_parked(slot.after())?;
            Ok::<_, ProtocolError>(Peer {
                client: None,
                peer,
                wake,
                idle_at,
                monitor: None,
                query: None,
                synced: None,
                query_complete: false,
                query_incomplete: false,
                monitor_incomplete: false,
                held: None,
                next_monitor: None,
                next_query: None,
                guard: Guard::default(),
                retry_query: None,
                retry_monitor: None,
                retry_work: None,
                hard_at: None,
                wake_at: None,
            })
        })?;
        self.ready.schedule(row.after());
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
        Ok(row)
    }
    /// Enumerate only original real HELLO hints, never URL-only cache entries.
    /// The HELLO profile's exact coverage remains explicit; no address acquires
    /// authenticated reachability merely because its metadata signature passed.
    pub fn visit_hello(
        &mut self,
        peer: PeerId,
        utc: u64,
        start: usize,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(CandidateView<'_, 'id>) -> Result<VisitControl, ProtocolError>,
    ) -> Result<Visit, ProtocolError> {
        let row = self.desire(peer)?;
        let mut visit = self.cache.visit_hello(peer, utc, start, quantum, visitor)?;
        let p = &self.peers[row];
        visit.finished =
            visit.finished && p.synced_now() && !p.monitor_incomplete && p.held.is_none();
        Ok(visit)
    }
    /// Fixed number of explicit monitor source owners.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.peers.limit()
    }
    /// Peers with original currently desired read-only intents. Callers may
    /// explicitly `retire` these as soon as their last transport demand ends.
    pub fn desired_peers(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.peers
            .iter()
            .filter_map(|(_, p)| p.is_desired().then_some(p.peer))
    }
    /// Whether the actual current monitor SYNC and successful URL END have both
    /// been observed. False also covers retained capacity/policy gaps.
    #[must_use]
    pub fn complete(&self, peer: PeerId) -> bool {
        self.peers.find(peer).is_ok_and(|row| {
            let p = &self.peers[row];
            p.is_desired()
                && p.query_complete
                && p.synced_now()
                && !p.query_incomplete
                && !p.monitor_incomplete
                && p.held.is_none()
                && self.query_held.as_ref().is_none_or(|(i, _)| *i != row)
        })
    }
    /// Read already retained provenance without granting source or dial authority.
    #[must_use]
    pub fn candidate(&self, peer: PeerId, address: &[u8]) -> Option<CandidateView<'_, 'id>> {
        self.cache.find(peer, address)
    }
    /// Request actual cancellation of this peer's original operations on the next
    /// poll. The slot stays occupied until their real terminal events are drained.
    /// This method does no IO and does not claim cancellation/physical retirement.
    pub fn retire(&mut self, peer: PeerId) -> Result<(), ProtocolError> {
        let slot = self.peers.find(peer).map_err(|_| ProtocolError::NotFound)?;
        self.request_retire(slot);
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
        Ok(())
    }
    /// Retire discovery demands from the previous local identity. Subsequent
    /// polls drain cancellations under each original source and deadline.
    pub fn retire_all(&mut self) {
        let mut i = 0;
        while let Some(slot) = self.peers.at(i) {
            self.request_retire(slot);
            i += 1;
        }
        if let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }

    fn request_retire(&mut self, slot: PackedSlot) {
        self.peers[slot].retire();
        self.peers.refresh(slot, &self.query);
        self.ready.schedule(slot.after());
    }
    /// Permanently stop all actual MQ owners first, without consulting a logical
    /// clock. Each cleanup result and retained original completion is reported;
    /// independent sources are closed even if one cleanup fails.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event<'id>)) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        close_client(&mut self.query, Source::Queries, observe);
        self.ready.clear();
        while let Some(slot) = self.peers.last() {
            let p = &mut self.peers[slot];
            let source = Source::Monitor(p.peer);
            if let Some(client) = &mut p.client {
                close_client(client, source, observe);
            }
            self.peers.set_query(slot, None);
            self.peers.remove(slot);
        }
        self.monitors.close();
        self.query_held = None;
        self.cache_wake = None;
        self.alarm = None;
        observe(Event::Closed);
    }
    /// Poll actual sources fairly, bounded by `io_quantum`, preserving native
    /// partial cursors when this call/future is cancelled. Hard native guards
    /// are checked and registered before any CLIENT clock wait can be pending.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Step, Error>> {
        if self.closed {
            return Poll::Ready(Ok(Step::Closed));
        }
        if self.waker.as_ref().is_none_or(|w| !w.will_wake(cx.waker())) {
            self.waker = Some(cx.waker().clone());
        }
        let result = self.poll_inner(cx, wait, observe);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.close_all(observe);
        }
        result
    }
    /// Optional cancellation-safe future wrapper; the owner retains all state.
    pub async fn drive(
        &mut self,
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Step, Error> {
        std::future::poll_fn(|cx| self.poll(cx, wait, observe)).await
    }
}
impl AddressSource for Provider<'_> {
    fn visit(
        &mut self,
        peer: PeerId,
        utc: u64,
        start: usize,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(&[u8]) -> Result<VisitControl, ProtocolError>,
    ) -> Result<Visit, ProtocolError> {
        let row = self.desire(peer)?;
        let mut visit = self.cache.visit(peer, utc, start, quantum, visitor)?;
        let p = &self.peers[row];
        visit.finished = visit.finished
            && p.query_complete
            && p.synced_now()
            && !p.query_incomplete
            && !p.monitor_incomplete
            && p.held.is_none()
            && self.query_held.as_ref().is_none_or(|(i, _)| *i != row);
        Ok(visit)
    }
}
impl Drop for Provider<'_> {
    fn drop(&mut self) {
        self.close_all(&mut |_| {});
    }
}
fn present(client: &Client<'_>, operation: Operation<'_>) -> bool {
    client.credit(operation).is_ok()
}
fn poll_client<'id>(
    client: &mut Client<'id>,
    cx: &mut Context<'_>,
    receive: bool,
) -> Poll<Result<Progress<'id>, Error>> {
    if receive {
        std::pin::pin!(client.drive(None)).as_mut().poll(cx)
    } else {
        std::pin::pin!(client.drive_writes(None)).as_mut().poll(cx)
    }
}
fn minimum(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}
fn close_client<'id>(
    client: &mut Client<'id>,
    source: Source,
    observe: &mut impl FnMut(Event<'id>),
) {
    match client.close() {
        Ok(Some(progress)) => observe(Event::Native { source, progress }),
        Ok(None) => {}
        Err(error) => observe(Event::Cleanup { source, error }),
    }
    while let Some(progress) = client.next_event() {
        observe(Event::Native { source, progress });
    }
}
