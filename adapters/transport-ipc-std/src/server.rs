mod address_cache;
pub mod burst;
mod clients;
pub mod dv_bridge;
#[cfg(test)]
mod frame_ownership_tests;
mod retirement;
use crate::{framed::Framed, maintenance::Work as MaintenanceWork};
pub use address_cache::{AddressStore, AddressWrite};
use clients::{Client, ClientSlot, Clients, DvWake, ReadStatus};
use dv_bridge::InboxWake;
use gnunet_service_runtime::service::Listener;
use gnunet_service_runtime::{connection::Connection, framing::FrameStorage};
use gnunet_transport::p2p::DvFrame;
use gnunet_transport::{
    ClientId, Engine, Output, PeerId, QueueRejection, ReceiveOutcome, Signer, Times, WorkDeferral,
    WorkStatus,
};
use gnunet_types::{Entropy, Error, MonoInstant};
use gnunet_wire::official::{AbsoluteTime, message_type as mt};
pub use retirement::{DvRetirementWork, NativeGuardEvent, NativeRetirement, RetirementCause};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// One fair physical/protocol step, including observable nonfatal input refusal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// Actual admission, IO or protocol progress; no delivery is inferred.
    Progress,
    /// Exact slow observation MQ was physically retired; no gap or END is fabricated.
    MonitorRetired(gnunet_transport::monitor::Retirement),
    /// Original known queue refused a numeric update and remains available.
    InputRejected(QueueRejection),
    /// One complete original address ADD refused local quota; owner stays live.
    AddressRejected(gnunet_transport::addresses::AddressRejection),
    /// Input/timer progress committed; this original TX needs explicit retry.
    WorkDeferred(WorkDeferral),
}
/// Finite original accepted-source, partial-input and output-head bounds.
#[derive(Clone, Copy, Debug)]
pub struct NativeLimits {
    /// Whole accepted IPC source lease.
    pub lifetime: Duration,
    /// First positive input byte through complete frame.
    pub input: Duration,
    /// Each original queued head through whole write; progress cannot renew it.
    pub output: Duration,
}
impl Default for NativeLimits {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(86400),
            input: Duration::from_secs(10),
            output: Duration::from_secs(10),
        }
    }
}
impl NativeLimits {
    fn validate(self) -> Result<(), Error> {
        for d in [self.lifetime, self.input, self.output] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Error::InvalidInput);
            }
        }
        Ok(())
    }
}
/// Output FIFO readiness is independent of already admitted physical IO.
#[derive(Clone, Copy, Eq, PartialEq)]
enum OutputState {
    Ready,
    Deferred,
    // Yield to the Bridge's exact original cancellation before any old write.
    Retiring,
}
/// Caller-driven process-level TRANSPORT IPC host, with fair socket directions.
/// Dropped step futures retain all original buffers/cursors/connection owners.
pub struct Server {
    native_retirement: Option<NativeRetirement>,
    burst_deadline: Option<burst::Guard>,
    discovery: crate::discovery::Pending,
    engine: Engine,
    clients: Clients,
    cursor: usize,
    maximum: usize,
    pending_bytes: usize,
    pending_frame: Option<(ClientId, FrameStorage)>,
    settled_step: Option<Step>,
    monitor_retirements: std::collections::VecDeque<gnunet_transport::monitor::Retirement>,
    timer_step: Option<(MaintenanceWork, Step)>,
    native: NativeLimits,
    dv_native_epoch: Option<Instant>,
    tolerant: bool,
    alarm: Option<Pin<Box<Sleep>>>,
}
impl Server {
    /// Construct a host around its already-reserved pure engine.
    pub fn new(engine: Engine, maximum: usize, pending_bytes: usize) -> Result<Self, Error> {
        Self::new_with_native(engine, maximum, pending_bytes, NativeLimits::default())
    }
    /// Set finite native bounds without opening sockets or starting tasks or timers.
    /// Attach any DV source through the host so its deadlines have a native epoch.
    pub fn new_with_native(
        engine: Engine,
        maximum: usize,
        pending_bytes: usize,
        native: NativeLimits,
    ) -> Result<Self, Error> {
        native.validate()?;
        if maximum == 0 || pending_bytes < 65535 || engine.dv_source_active() {
            return Err(Error::InvalidInput);
        }
        let clients = Clients::new(maximum)?;
        let mut monitor_retirements = std::collections::VecDeque::new();
        monitor_retirements
            .try_reserve_exact(maximum)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            native_retirement: None,
            burst_deadline: None,
            discovery: crate::discovery::Pending::default(),
            engine,
            clients,
            cursor: 0,
            maximum,
            pending_bytes,
            pending_frame: None,
            settled_step: None,
            monitor_retirements,
            timer_step: None,
            native,
            dv_native_epoch: None,
            tolerant: false,
            alarm: None,
        })
    }
    /// Standard SERVICE tolerance applies only to unknown IPC types, never to
    /// malformed known messages, role/credit errors or unsupported peer bodies.
    pub fn set_tolerant(&mut self, tolerant: bool) {
        self.tolerant = tolerant;
    }
    /// Drive one due original1300 connection demand against a candidate source.
    /// Call this along with native steps/ticks. Keep the source instance stable
    /// for the server's lifetime so that it can interpret its continuations.
    /// Temporary refusals defer the demand; other failures retain its lease.
    /// `now` is engine logical time, `utc` is actual expiry-checking UTC.
    pub fn discover(
        &mut self,
        now: u64,
        utc: u64,
        source: &mut impl crate::discovery::AddressSource,
        quantum: core::num::NonZeroUsize,
    ) -> Result<crate::discovery::DiscoveryStep, Error> {
        self.discover_at(
            Times::new(MonoInstant(now), AbsoluteTime::from_micros(utc)),
            source,
            quantum,
        )
    }
    /// Drive an original demand with independent scheduling/record-expiry
    /// coordinates. Candidate source expiry uses this sample's actual absolute.
    /// Uses the same source ownership and retry contract as [`Self::discover`].
    pub fn discover_at(
        &mut self,
        times: Times,
        source: &mut impl crate::discovery::AddressSource,
        quantum: core::num::NonZeroUsize,
    ) -> Result<crate::discovery::DiscoveryStep, Error> {
        self.discovery
            .drive_at(&mut self.engine, times, source, quantum)
    }
    /// Borrow actual protocol/resource state for observation.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
    /// Borrow the original aggregate while the real PILS port prepares its copy.
    pub fn address_publication(
        &self,
    ) -> Result<Option<gnunet_transport::addresses::Publication<'_>>, Error> {
        self.engine.address_publication()
    }
    /// Current original ADDs independently of the aggregate FEED write state.
    pub fn local_addresses(
        &self,
    ) -> impl Iterator<Item = gnunet_transport::addresses::LocalAddress<'_>> {
        self.engine.local_addresses()
    }
    /// Check an original admitted ADD before handing its certificate to storage.
    pub fn owns_local_address(&self, lease: &gnunet_transport::addresses::AddressLease) -> bool {
        self.engine.owns_local_address(lease)
    }
    /// Original FLOW provider demand; it carries no durable receipt by itself.
    pub fn monotime_demand(&self) -> Option<&gnunet_transport::monotime::Demand> {
        self.engine.monotime_demand()
    }
    /// Supply an actual committed original range without rebinding its Engine.
    pub fn supply_monotime(
        &mut self,
        id: &gnunet_transport::monotime::DemandId,
        span: gnunet_transport::monotime::Span,
        times: Times,
    ) -> Result<(), Error> {
        self.engine.supply_monotime(id, span, times)
    }
    /// Retire an exact original demand without extending its targets.
    pub fn retire_monotime(
        &mut self,
        id: &gnunet_transport::monotime::DemandId,
    ) -> Result<(), Error> {
        self.engine.retire_monotime(id)
    }
    /// Record an actual unusable commit as burnt, without authorizing output.
    pub fn burn_monotime(
        &mut self,
        id: &gnunet_transport::monotime::DemandId,
        span: gnunet_transport::monotime::Span,
    ) -> Result<(), Error> {
        self.engine.burn_monotime(id, span)
    }
    /// Original aggregate view even after its FEED write is settled.
    pub fn address_snapshot(&self) -> Result<gnunet_transport::addresses::Publication<'_>, Error> {
        self.engine.address_snapshot()
    }
    /// Reconcile exact ADD ownership only after it or the aggregate changed.
    pub fn address_snapshot_after(
        &self,
        previous: Option<&gnunet_transport::addresses::AddressVersion>,
    ) -> Result<Option<gnunet_transport::addresses::Publication<'_>>, Error> {
        self.engine.address_snapshot_after(previous)
    }
    /// Compare an observed public HELLO's claims with this original resource set.
    pub fn addresses_match(&self, hello: gnunet_hello::Hello<'_>) -> bool {
        self.engine.addresses_match(hello)
    }
    /// Create a new current-resource publication, never replay an old FEED body.
    pub fn refresh_address_publication(&mut self) -> Result<(), Error> {
        self.engine.refresh_address_publication()
    }
    /// Claim only after the actual current-PILS FEED operation was admitted.
    pub fn claim_address_publication(
        &mut self,
        id: &gnunet_transport::addresses::PublicationId,
    ) -> Result<(), Error> {
        self.engine.claim_address_publication(id)
    }
    /// Record the original local full write; this does not acknowledge application.
    pub fn address_publication_written(
        &mut self,
        id: &gnunet_transport::addresses::PublicationId,
    ) -> Result<(), Error> {
        self.engine.address_publication_written(id)
    }
    /// Borrow the original unclaimed purpose35 signing effect.
    pub fn validation_request(&self) -> Option<&gnunet_transport::signing::ValidationRequest> {
        self.engine.validation_request()
    }
    /// Claim only after the real signing-service owner admitted its operation.
    pub fn claim_validation(
        &mut self,
        id: &gnunet_transport::signing::ValidationId,
    ) -> Result<(), Error> {
        self.engine.claim_validation(id)
    }
    /// Query retirement without granting authority to a replacement owner.
    #[must_use]
    pub fn validation_live(&self, id: &gnunet_transport::signing::ValidationId) -> bool {
        self.engine.validation_live(id)
    }
    /// Cancel the pure original while original handed native bytes still drain.
    pub fn cancel_validation(
        &mut self,
        id: &gnunet_transport::signing::ValidationId,
    ) -> Result<(), Error> {
        self.engine.cancel_validation(id)
    }
    /// Validate the actual signer/snapshot and enqueue the exact original route.
    /// Local resource rejection retains the pure effect; no IPC input is replayed.
    pub fn complete_validation(
        &mut self,
        id: &gnunet_transport::signing::ValidationId,
        signer: PeerId,
        signature: [u8; 64],
        now: u64,
    ) -> Result<(), Error> {
        self.complete_validation_at(id, signer, signature, Times::shared_coordinate(now))
    }
    /// Complete the exact original signed effect with actual independent clocks;
    /// retained signature TTL and original route checks use only local mono.
    pub fn complete_validation_at(
        &mut self,
        id: &gnunet_transport::signing::ValidationId,
        signer: PeerId,
        signature: [u8; 64],
        times: Times,
    ) -> Result<(), Error> {
        self.engine
            .complete_validation_at(id, signer, signature, times)
    }
    /// Admit an already owned canonical connection; listener/ACL selection is external.
    /// Official applications may remain completely idle without an INIT. Their
    /// original source lease and accepted-source cap apply immediately; the
    /// partial-input bound begins only with actual positive input bytes.
    pub fn admit(&mut self, connection: Connection) -> Result<ClientId, Error> {
        if self
            .clients
            .len()
            .checked_add(self.monitor_retirements.len())
            .is_none_or(|n| n >= self.maximum)
        {
            return Err(Error::Capacity);
        }
        let now = Instant::now();
        let lease = now
            .checked_add(self.native.lifetime)
            .ok_or(Error::Overflow)?;
        let io = Framed::new(connection, self.pending_bytes)?;
        self.clients.admit(&mut self.engine, io, lease)
    }
    fn close(&mut self, index: ClientSlot) -> Result<(), Error> {
        let client = self.clients.remove(index).ok_or(Error::Stale)?;
        if self
            .pending_frame
            .as_ref()
            .is_some_and(|(id, _)| *id == client.id)
        {
            drop(self.pending_frame.take());
        }
        let Client { id, io, .. } = client;
        drop(io);
        self.burst_native_closed(&id);
        self.engine.close(&id)
    }
    /// Soft shutdown drains actual non-monitor sources. Monitor-only sockets
    /// never keep a standard SOFT_SHUTDOWN service alive by themselves.
    pub fn draining_complete(&self) -> bool {
        self.clients.iter().all(|c| c.monitor)
    }
    /// Physical accepted-source retirement; no clock sample or fake callback.
    pub fn close_client(&mut self, id: &ClientId) -> Result<(), Error> {
        let index = self.clients.slot_of(id).ok_or(Error::Stale)?;
        self.close(index)
    }
    /// Apply the replacement after the original output fence has settled.
    /// Communicator streams and address leases retain their original owners.
    pub fn replace_local_peer(&mut self, peer: PeerId) -> Result<(), Error> {
        if self.has_identity_output() {
            return Err(Error::WouldBlock);
        }
        self.engine.replace_local_peer(peer)?;
        // The old maintenance output is settled; its step must not be
        // returned as a result of the replacement identity's first tick.
        self.timer_step = None;
        Ok(())
    }
    fn has_identity_output(&self) -> bool {
        self.pending_frame.is_some()
            || self.engine.has_queued_output()
            || self
                .clients
                .iter()
                .any(|client| client.io.queued_frames() != 0)
    }
    /// Close CORE streams and settle already admitted output on its originals.
    /// Native bounds may retire an original stream. No request, job, signature
    /// or transport tick is admitted while the identity is being replaced.
    /// A retiring DV source can settle its original flow-control output. The
    /// fence completes after it detaches, and leaves tagged frames to the
    /// original bridge.
    pub fn poll_identity_outputs(
        &mut self,
        cx: &mut Context<'_>,
        store: &mut impl AddressStore,
    ) -> Poll<Result<(), Error>> {
        if self.engine.dv_source_accepting() {
            return Poll::Pending;
        }
        for rank in (0..self.clients.len()).rev() {
            let index = self.clients.slot_at(rank).ok_or(Error::Stale)?;
            if self.engine.is_core_client(&self.clients[index].id)? {
                self.close(index)?;
            }
        }
        let result = self.poll_original_outputs(cx, store);
        if self.engine.dv_source_active() && matches!(result, Poll::Ready(Ok(()))) {
            return Poll::Pending;
        }
        result
    }
    /// Flush untagged output for the exact retiring DV source without reading
    /// new requests or closing unrelated CORE clients. Tagged output still
    /// belongs to the bridge. Queuing a flow-control reply grants no remote ACK.
    /// The caller must register a wake at `hard` while this returns pending.
    pub fn poll_retiring_dv_outputs(
        &mut self,
        cx: &mut Context<'_>,
        source: &gnunet_transport::dv_bridge::Source,
        hard: Instant,
        store: &mut impl AddressStore,
    ) -> Poll<Result<(), Error>> {
        if self.engine.dv_current_source() != Some(source) {
            return Poll::Ready(Err(Error::Stale));
        }
        if self.engine.dv_source_accepting() {
            return Poll::Ready(Err(Error::NotReady));
        }
        if Instant::now() >= hard {
            return Poll::Ready(Err(Error::Deadline));
        }
        self.poll_original_outputs(cx, store)
    }
    fn poll_original_outputs(
        &mut self,
        cx: &mut Context<'_>,
        store: &mut impl AddressStore,
    ) -> Poll<Result<(), Error>> {
        if self.poll_native_guard(cx)?.is_some() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let prepared = self.poll_outputs(store);
        if let Poll::Ready(Err(error)) = prepared {
            return Poll::Ready(Err(error));
        }
        let pending = prepared.is_pending()
            || self
                .clients
                .iter()
                .any(|client| client.io.queued_frames() != 0);
        let mut observer = dv_bridge::NoObserver;
        self.clients.begin_writes(cx.waker());
        while let Some(index) = self.clients.next_write() {
            if self.clients[index].io.tagged_sends().next().is_some() {
                // The original bridge must settle this writer. Keep its
                // readiness available when the regular driver resumes.
                self.clients.schedule_write(index);
                continue;
            }
            match self.poll_native_write(cx, index, &mut observer) {
                Poll::Ready(Ok(())) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        if pending {
            // Staging an Engine frame above may introduce an earlier native
            // deadline even when every socket write is currently blocked.
            if self.poll_native_guard(cx)?.is_some() {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    /// Physically retire one exact failed observer before any old source IO.
    fn retire_monitor(&mut self) -> Result<Option<ClientId>, Error> {
        if self.monitor_retirements.len() >= self.maximum {
            return Ok(None);
        }
        let Some(original) = self.engine.take_monitor_retirement() else {
            return Ok(None);
        };
        let id = original.client.clone();
        let index = self.clients.slot_of(&id);
        self.monitor_retirements.push_back(original);
        if let Some(index) = index {
            self.close(index)?;
        }
        Ok(Some(id))
    }
    /// Check/register original native bounds while an observer or canonical time
    /// is pending. Reclaim fully local transfers; retire original MQs for native
    /// or uncertain debt. The returned action distinguishes those two facts.
    pub fn poll_native_guard(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<NativeGuardEvent>, Error> {
        self.poll_native_guard_at(cx, Instant::now())
    }

    fn poll_native_guard_at(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
    ) -> Result<Option<NativeGuardEvent>, Error> {
        if let Some(id) = self.retire_monitor()? {
            return Ok(Some(NativeGuardEvent::SourceRetired(id)));
        }
        if let Some(id) = self.burst_expired(now)? {
            self.close_client(&id)?;
            return Ok(Some(NativeGuardEvent::SourceRetired(id)));
        }
        let dv_due = match self.clients.dv_wake(&self.engine, now)? {
            DvWake::Idle => None,
            DvWake::At(at) => Some(at),
            DvWake::Expired { client, cause } => {
                return self.dv_retire_expired(client, cause).map(Some);
            }
        };
        if let Some(i) = self.clients.first_expired(now) {
            let id = self.clients[i].id.clone();
            self.close_observed(i, RetirementCause::NativeDeadline)?;
            return Ok(Some(NativeGuardEvent::SourceRetired(id)));
        }
        let inbox_due = match self.dv_inbox_wake(now)? {
            InboxWake::Idle => None,
            InboxWake::At(at) => Some(at),
            InboxWake::Expired(end) => return Ok(Some(NativeGuardEvent::DvIngressExpired(end))),
        };
        let due = self
            .clients
            .native_target()
            .into_iter()
            .chain(dv_due)
            .chain(inbox_due)
            .chain(self.burst_next_deadline())
            .min();
        if let Some(at) = due {
            let alarm = self
                .alarm
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            if alarm.deadline() != at {
                alarm.as_mut().reset(at);
            }
            if alarm.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        } else {
            self.alarm = None;
        }
        Ok(None)
    }
    fn poll_outputs(&mut self, store: &mut impl AddressStore) -> Poll<Result<(), Error>> {
        self.poll_outputs_observed(store, &mut dv_bridge::NoObserver)
    }
    fn poll_outputs_observed(
        &mut self,
        store: &mut impl AddressStore,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) -> Poll<Result<(), Error>> {
        match self.outputs_inner(store, observer) {
            Ok(OutputState::Ready) => Poll::Ready(Ok(())),
            Ok(OutputState::Deferred | OutputState::Retiring) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn outputs_inner(
        &mut self,
        store: &mut impl AddressStore,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) -> Result<OutputState, Error> {
        loop {
            while self.retire_monitor()?.is_some() {}
            if self.pending_frame.is_none() {
                match self.engine.output() {
                    Some(Output::Frame { client, bytes }) => {
                        self.pending_frame = Some((client, bytes))
                    }
                    Some(Output::Validated {
                        peer,
                        address,
                        until,
                    }) => {
                        store.cache_address(AddressWrite::new(peer, until, address));
                        continue;
                    }
                    None => break,
                }
            }
            let Some((client, frame)) = self.pending_frame.as_ref() else {
                break;
            };
            let Some(index) = self.clients.slot_of(client) else {
                drop(self.pending_frame.take());
                continue;
            };
            let tag = self.engine.dv_frame_tag(client, frame.bytes());
            let parent = tag.as_ref().and_then(|id| self.engine.dv_chunk_parent(id));
            if let Some(parent) = &parent {
                match observer.ready(parent, &self.engine) {
                    Ok(dv_bridge::NativeAdmission::Admit) => {}
                    Ok(dv_bridge::NativeAdmission::Deferred) => return Ok(OutputState::Deferred),
                    Ok(dv_bridge::NativeAdmission::Retiring) => return Ok(OutputState::Retiring),
                    Err(error) => {
                        self.close_after_observer_refusal(index, error, observer);
                        return Err(error);
                    }
                }
            }
            let reserved = if tag.is_some() {
                self.clients.io_mut(index).reserve_tagged(frame.len())
            } else {
                self.clients.io_mut(index).reserve(frame.len())
            };
            match reserved {
                Ok(()) => {}
                Err(Error::WouldBlock) => {
                    if gnunet_wire::official::Frame::decode(frame.bytes()).is_ok_and(|f| {
                        matches!(
                            f.header().message_type(),
                            mt::TRANSPORT_MONITOR_DATA
                                | mt::TRANSPORT_MONITOR_END
                                | mt::TRANSPORT_LINK_LIST_RESPONSE
                                | mt::TRANSPORT_LINK_LIST_RESPONSE_END
                        )
                    }) {
                        self.monitor_retirements
                            .push_back(gnunet_transport::monitor::Retirement {
                                client: client.clone(),
                                reason: Error::WouldBlock,
                            });
                    }
                    drop(self.pending_frame.take());
                    self.close_observed(index, RetirementCause::OutputPressure)?;
                    continue;
                }
                // Retain the exact original effect and bytes on a metadata
                // allocation refusal. No engine replay or false delivery occurs.
                Err(error) => return Err(error),
            }
            let output = match self.clients[index].output() {
                Some(at) => Some(at),
                None => Some(
                    Instant::now()
                        .checked_add(self.native.output)
                        .ok_or(Error::Overflow)?,
                ),
            };
            let command = gnunet_wire::official::Frame::decode(frame.bytes())?
                .header()
                .message_type()
                == gnunet_wire::official::message_type::TRANSPORT_START_BURST;
            if command && !self.burst_queue_allowed(client) {
                return Err(Error::NotReady);
            }
            let Some((client, frame)) = self.pending_frame.take() else {
                return Err(Error::Stale);
            };
            if let Err(rejected) = self.clients.queue(index, frame, tag.clone()) {
                self.pending_frame = Some((client, rejected.value));
                return Err(rejected.reason);
            }
            if command {
                let end = self.clients[index].io.queued_cursor();
                self.burst_queued(&client, end)?;
            }
            self.clients.set_output(index, output);
            if let Some(tag) = &tag
                && let Some(parent) = self.engine.dv_chunk_queued(tag)?
                && let Err(error) = observer.queued(&parent)
            {
                self.close_after_observer_refusal(index, error, observer);
                return Err(error);
            }
        }
        Ok(OutputState::Ready)
    }
    /// Drive or resume the selected maintenance operation and settle its output.
    pub fn poll_maintenance_at(
        &mut self,
        work: MaintenanceWork,
        times: Times,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
    ) -> Poll<Result<Step, Error>> {
        self.poll_maintenance_observed_at(work, times, entropy, store, &mut dv_bridge::NoObserver)
    }

    /// Drive the same maintenance turn through its native output observer.
    pub fn poll_maintenance_observed_at(
        &mut self,
        work: MaintenanceWork,
        times: Times,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) -> Poll<Result<Step, Error>> {
        self.engine.validate_times(times)?;
        match &self.timer_step {
            Some((original, _)) if *original != work => return Poll::Ready(Err(Error::Conflict)),
            Some(_) => {}
            None => {
                let status = match work {
                    MaintenanceWork::Tick => self.engine.tick_at(times, entropy)?,
                    MaintenanceWork::Retry => self.engine.retry_deferred_at(times, entropy)?,
                };
                self.timer_step = Some((work, Self::work_step(status)));
            }
        }
        match self.poll_outputs_observed(store, observer) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Poll::Ready(
                self.timer_step
                    .take()
                    .map(|(_, step)| step)
                    .ok_or(Error::NotReady),
            ),
        }
    }
    fn work_step(status: WorkStatus) -> Step {
        match status {
            WorkStatus::Ready => Step::Progress,
            WorkStatus::Deferred(reason) => Step::WorkDeferred(reason),
        }
    }
    /// Consume a complete head once, or retain a business head behind the
    /// domain barrier. Maintenance uses the same bounded communicator handlers
    /// without pumping new business Jobs; it never overwrites a settled result.
    fn receive_frame<S: Signer, E: Entropy>(
        &mut self,
        index: ClientSlot,
        times: Times,
        signer: &mut S,
        entropy: &mut E,
        observer: &mut dyn dv_bridge::NativeObserver,
        maintenance: bool,
    ) -> Result<Option<Step>, Error> {
        let frame = self.clients[index].io.frame().ok_or(Error::NotReady)?;
        let dv_input = dv_bridge::classify_dv(frame);
        let origin = self.clients[index].dv_rx_source();
        let current = self.engine.dv_current_source();
        if dv_input == Some(DvFrame::Direct) && origin.is_some() && origin != current {
            self.close_observed(index, RetirementCause::DvSourceRetired)?;
            return Ok(Some(Step::Progress));
        }
        let dv_bound = if current.is_some() && dv_input.is_some() {
            // A complete raw DV head may be waiting on Actor slots
            // that themselves owe SEND_ACKs later on this same MQ.
            // Move it to the existing bounded Engine inbox, retaining
            // its original first-byte/source bounds, so control input
            // can continue. Retirement still fences all old bytes.
            if !self.engine.dv_source_accepting() {
                return Ok(None);
            }
            let Some(source) = origin.filter(|_| origin == current).cloned() else {
                self.close_observed(index, RetirementCause::DvSourceRetired)?;
                return Ok(Some(Step::Progress));
            };
            let hard = self.clients[index].input_hard();
            let native = Instant::now();
            if native >= hard {
                self.close_observed(index, RetirementCause::NativeDeadline)?;
                return Ok(Some(Step::Progress));
            }
            let remaining = u64::try_from(hard.duration_since(native).as_micros())
                .map_err(|_| Error::Overflow)?;
            let until = MonoInstant(
                times
                    .monotonic()
                    .0
                    .checked_add(remaining)
                    .filter(|value| *value != u64::MAX && remaining != 0)
                    .ok_or(Error::Deadline)?,
            );
            let absolute = times
                .absolute_after(gnunet_wire::official::RelativeTime::from_micros(remaining))?;
            Some((source, until, absolute))
        } else {
            None
        };
        let id = self.clients[index].id.clone();
        let message_type = gnunet_wire::official::Frame::decode(frame)?
            .header()
            .message_type();
        if !maintenance && self.tolerant && !known_ipc(message_type) {
            self.clients.release_input(index);
            return Ok(Some(Step::Progress));
        }
        if message_type == gnunet_wire::official::message_type::TRANSPORT_BURST_FINISHED
            && !self.burst_callback_allowed(&id)
        {
            self.clients.release_input(index);
            return Ok(Some(Step::Progress));
        }
        let monitor = message_type == mt::TRANSPORT_MONITOR_START;
        let result = if !maintenance && message_type == mt::TRANSPORT_LINK_LIST_REQUEST {
            Some(
                self.engine
                    .receive_links_at(&id, frame, times, signer, |engine, peer| {
                        observer.links(engine, peer)
                    }),
            )
        } else {
            let engine = &mut self.engine;
            self.clients
                .io_mut(index)
                .with_frame_input(|frame| {
                    if let Some((source, until, absolute_until)) = dv_bound {
                        let input = gnunet_transport::dv_bridge::NativeInput {
                            source: &source,
                            owner: &id,
                            frame,
                            until,
                            absolute_until,
                        };
                        if maintenance {
                            engine
                                .receive_dv_maintenance_at(input, times, signer, entropy)
                                .transpose()
                        } else {
                            Some(engine.receive_dv_at(input, times, signer, entropy))
                        }
                    } else if maintenance {
                        engine
                            .receive_maintenance_from_at(&id, frame, times, signer, entropy)
                            .transpose()
                    } else {
                        Some(engine.receive_from_at(&id, frame, times, signer, entropy))
                    }
                })
                .ok_or(Error::NotReady)?
        };
        let Some(result) = result else {
            return Ok(None);
        };
        self.clients.release_input(index);
        let step = match result {
            Ok(ReceiveOutcome::Accepted) => {
                if monitor {
                    self.clients.mark_monitor(index);
                }
                Step::Progress
            }
            Ok(ReceiveOutcome::Rejected(rejection)) => Step::InputRejected(rejection),
            Ok(ReceiveOutcome::AddressRejected(rejection)) => Step::AddressRejected(rejection),
            Ok(ReceiveOutcome::WorkDeferred(reason)) => Step::WorkDeferred(reason),
            Err(reason)
                if matches!(
                    message_type,
                    mt::TRANSPORT_MONITOR_START | mt::TRANSPORT_LINK_LIST_REQUEST
                ) =>
            {
                self.close(index)?;
                Step::MonitorRetired(gnunet_transport::monitor::Retirement { client: id, reason })
            }
            // The complete input has been consumed once. These local
            // failures are supervision causes, never malformed-peer
            // evidence. Do not replay it or retire a shared MQ here.
            Err(error @ (Error::Capacity | Error::Entropy | Error::TimeUncertain | Error::Io)) => {
                return Err(error);
            }
            Err(_) => {
                self.close(index)?;
                Step::Progress
            }
        };
        Ok(Some(step))
    }
    fn close_after_observer_refusal(
        &mut self,
        index: ClientSlot,
        reason: Error,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) {
        if let Err(cleanup) = self.close_observed(index, RetirementCause::ObserverRefusal(reason)) {
            observer.cleanup(cleanup);
        }
    }

    fn poll_native_write(
        &mut self,
        cx: &mut Context<'_>,
        index: ClientSlot,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) -> Poll<Result<(), Error>> {
        let engine = &mut self.engine;
        let mut progress_error = None;
        let mut observer_refusal = None;
        let actual = self.clients.poll_write(index, |id, bytes, complete| {
            let parent = engine.dv_chunk_parent(id);
            if let Err(error) = engine.dv_ipc_progress(id, bytes, complete) {
                progress_error.get_or_insert(error);
            }
            if let Some(parent) = parent
                && let Err(error) = observer.exposed(&parent, bytes)
            {
                observer_refusal.get_or_insert(error);
                progress_error.get_or_insert(error);
            }
        });
        if let Some(error) = progress_error {
            if let Some(reason) = observer_refusal {
                self.close_after_observer_refusal(index, reason, observer);
            } else if let Err(cleanup) = self.close(index) {
                observer.cleanup(cleanup);
            }
            return Poll::Ready(Err(error));
        }
        match actual {
            Poll::Ready(Ok(progress)) => {
                if self.clients[index].io.queued_frames() == 0 {
                    self.clients.set_output(index, None);
                } else if progress.completed_frames > 0 {
                    let hard = Instant::now()
                        .checked_add(self.native.output)
                        .ok_or(Error::Overflow)?;
                    self.clients.set_output(index, Some(hard));
                }
                self.poll_native_guard(cx)?;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                self.close(index)?;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    /// Poll one fair native/protocol step. No tasks or background writers are spawned.
    /// Local resource failure is returned unchanged; it may follow input
    /// commit, so callers must not replay input. A failed socket/role closes its owner.
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        listener: Option<Listener<'_>>,
        now: u64,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
    ) -> Poll<Result<Step, Error>> {
        self.poll_step_at(
            cx,
            listener,
            Times::shared_coordinate(now),
            signer,
            entropy,
            store,
        )
    }
    /// Poll actual original IO with a fresh independent sample supplied by the
    /// caller. Native hard guards run before logical validation; source/input
    /// ownership and partial cursors remain unchanged across Pending.
    pub fn poll_step_at(
        &mut self,
        cx: &mut Context<'_>,
        listener: Option<Listener<'_>>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
    ) -> Poll<Result<Step, Error>> {
        self.poll_step_observed_at(
            cx,
            listener,
            times,
            dv_bridge::Ports {
                signer,
                entropy,
                store,
            },
            &mut dv_bridge::NoObserver,
        )
    }
    /// Same original actual IO, with synchronous DV admission/exposure receipts.
    /// Default poll_step_at retains DV-native frames until this real port drives.
    pub fn poll_step_observed_at<S: Signer, E: Entropy, A: AddressStore>(
        &mut self,
        cx: &mut Context<'_>,
        listener: Option<Listener<'_>>,
        times: Times,
        ports: dv_bridge::Ports<'_, S, E, A>,
        observer: &mut dyn dv_bridge::NativeObserver,
    ) -> Poll<Result<Step, Error>> {
        let dv_bridge::Ports {
            signer,
            entropy,
            store,
        } = ports;
        if self.poll_native_guard(cx)?.is_some() {
            return Poll::Ready(Ok(Step::Progress));
        }
        self.engine.validate_times(times)?;
        self.retire_monitor()?;
        if let Some(original) = self.monitor_retirements.pop_front() {
            return Poll::Ready(Ok(Step::MonitorRetired(original)));
        }
        let mut maintenance = match self.outputs_inner(store, observer)? {
            OutputState::Ready => false,
            OutputState::Deferred => true,
            OutputState::Retiring => return Poll::Pending,
        };
        // Engine output preparation can discover a bounded observer failure.
        // Retire it before entering any native read/write iteration.
        while self.retire_monitor()?.is_some() {}
        if let Some(original) = self.monitor_retirements.pop_front() {
            return Poll::Ready(Ok(Step::MonitorRetired(original)));
        }
        if !maintenance && let Some(step) = self.settled_step.take() {
            return Poll::Ready(Ok(step));
        }
        let (reads, writes) = self.clients.begin_turn(cx.waker());
        // Walk one bounded turn of listener, ready input and ready output.
        let accepts = !maintenance && self.clients.len() < self.maximum && listener.is_some();
        let mut remaining = [accepts, reads, writes];
        while remaining.contains(&true) {
            let direction = self.cursor;
            self.cursor = (direction + 1) % remaining.len();
            if !remaining[direction] {
                continue;
            }
            if self.burst_deadline.is_some()
                && let Some(id) = self.burst_expired(Instant::now())?
            {
                self.close_client(&id)?;
                return Poll::Ready(Ok(Step::Progress));
            }
            if direction == 0 {
                remaining[direction] = false;
                if !maintenance
                    && self.clients.len() < self.maximum
                    && let Some(listener) = listener
                {
                    match listener.poll_canonical_connection(cx) {
                        Poll::Ready(Ok(accepted)) => {
                            let (connection, _, _) = accepted.into_parts();
                            self.admit(connection)?;
                            return Poll::Ready(Ok(Step::Progress));
                        }
                        Poll::Ready(Err(_)) => return Poll::Ready(Err(Error::Io)),
                        Poll::Pending => {}
                    }
                }
                continue;
            }
            if direction == 1 {
                let Some(index) = self.clients.next_read() else {
                    remaining[direction] = false;
                    continue;
                };
                if self.clients[index].io.frame().is_some() {
                    let received =
                        self.receive_frame(index, times, signer, entropy, observer, maintenance);
                    if !matches!(received, Ok(Some(_))) {
                        self.clients.block_retained_input(index);
                    }
                    let Some(step) = received? else {
                        continue;
                    };
                    if maintenance {
                        // Report only this real callback/control progress. The
                        // earlier business result still owns settled_step.
                        return Poll::Ready(Ok(step));
                    }
                    self.settled_step = Some(step);
                    match self.outputs_inner(store, observer)? {
                        OutputState::Ready => {
                            return Poll::Ready(self.settled_step.take().ok_or(Error::NotReady));
                        }
                        OutputState::Deferred => {
                            maintenance = true;
                            // This input just committed. If its slot ended the
                            // rotation, arrange one further maintenance pass;
                            // stable barriers do not wake themselves.
                            cx.waker().wake_by_ref();
                        }
                        OutputState::Retiring => return Poll::Pending,
                    }
                    // The newly discovered barrier must not starve IO in this
                    // same bounded rotation. No new business head is consumed.
                    continue;
                }
                match self.clients.poll_read(
                    index,
                    self.native.input,
                    self.engine.dv_current_source(),
                )? {
                    Poll::Ready(ReadStatus::Progress) => {
                        self.poll_native_guard(cx)?;
                        return Poll::Ready(Ok(Step::Progress));
                    }
                    Poll::Ready(ReadStatus::Closed) => {
                        self.close(index)?;
                        return Poll::Ready(Ok(Step::Progress));
                    }
                    Poll::Pending => {}
                }
            } else {
                let Some(index) = self.clients.next_write() else {
                    remaining[direction] = false;
                    continue;
                };
                if let Poll::Ready(result) = self.poll_native_write(cx, index, observer) {
                    return Poll::Ready(result.map(|()| Step::Progress));
                }
            }
        }
        Poll::Pending
    }
    /// Await a step; cancellation preserves every retained owner and partial cursor.
    pub async fn step(
        &mut self,
        listener: Option<Listener<'_>>,
        now: u64,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
    ) -> Result<Step, Error> {
        self.step_at(
            listener,
            Times::shared_coordinate(now),
            signer,
            entropy,
            store,
        )
        .await
    }
    /// Cancellation-safe explicit-sample wrapper. It retains the supplied pair;
    /// real coordinators should call poll_step_at with fresh samples each turn.
    pub async fn step_at(
        &mut self,
        listener: Option<Listener<'_>>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
        store: &mut impl AddressStore,
    ) -> Result<Step, Error> {
        poll_fn(|cx| self.poll_step_at(cx, listener, times, signer, entropy, store)).await
    }
    /// Drop all physical clients after applying their real protocol close effects.
    /// Take one original observation refusal after physical retirement,
    /// including when an enclosing owner is already stopping.
    pub fn take_monitor_retirement(&mut self) -> Option<gnunet_transport::monitor::Retirement> {
        self.monitor_retirements.pop_front()
    }
    /// Physically retire every original owned source, preserving pending
    /// observation causes for the enclosing owner's explicit cleanup reporting.
    pub fn shutdown(&mut self) -> Result<(), Error> {
        let mut first = None;
        loop {
            match self.retire_monitor() {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        drop(self.pending_frame.take());
        self.settled_step = None;
        self.timer_step = None;
        self.alarm = None;
        self.discovery.0 = None;
        while let Some(slot) = self.clients.last() {
            if let Err(error) = self.close(slot) {
                first.get_or_insert(error);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

fn known_ipc(kind: gnunet_wire::official::MessageType) -> bool {
    use gnunet_wire::official::message_type::*;
    [
        TRANSPORT_SUGGEST,
        TRANSPORT_SUGGEST_CANCEL,
        TRANSPORT_REQUEST_HELLO_VALIDATION,
        TRANSPORT_START,
        TRANSPORT_SEND,
        TRANSPORT_RECV_OK,
        TRANSPORT_NEW_COMMUNICATOR,
        TRANSPORT_COMMUNICATOR_BACKCHANNEL,
        TRANSPORT_ADD_ADDRESS,
        TRANSPORT_DEL_ADDRESS,
        TRANSPORT_INCOMING_MSG,
        TRANSPORT_QUEUE_CREATE_OK,
        TRANSPORT_QUEUE_CREATE_FAIL,
        TRANSPORT_QUEUE_SETUP,
        TRANSPORT_QUEUE_UPDATE,
        TRANSPORT_QUEUE_TEARDOWN,
        TRANSPORT_SEND_MSG_ACK,
        TRANSPORT_BURST_FINISHED,
        TRANSPORT_MONITOR_START,
        TRANSPORT_LINK_LIST_REQUEST,
    ]
    .contains(&kind)
}

#[cfg(test)]
mod framing_resource_tests {
    use super::*;
    use gnunet_service_runtime::framing::OwnedFrame;
    use std::{sync::Arc, task::Wake};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test(flavor = "current_thread")]
    async fn pending_original_effect_is_wiped_on_matching_close_and_shutdown_without_ack()
    -> Result<(), Box<dyn std::error::Error>> {
        let engine = Engine::new(PeerId([0x21; 32]), gnunet_transport::Limits::default())?;
        let mut server = Server::new(engine, 2, 65535)?;
        let (a, mut pa) = crate::test_support::pair().await?;
        let (b, mut pb) = crate::test_support::pair().await?;
        let first = server.admit(a)?;
        let second = server.admit(b)?;
        server.pending_frame = Some((
            second.clone(),
            OwnedFrame::new(vec![0, 8, 0, 99, 0x71, 0x71, 0x71, 0x71]).into(),
        ));
        server.close_client(&first)?;
        assert!(
            server
                .pending_frame
                .as_ref()
                .is_some_and(|(id, _)| *id == second)
        );
        let mut bytes = Vec::new();
        pa.read_to_end(&mut bytes).await?;
        assert!(bytes.is_empty());
        server.shutdown()?;
        assert!(server.pending_frame.is_none());
        let mut bytes = Vec::new();
        pb.read_to_end(&mut bytes).await?;
        assert!(bytes.is_empty());
        assert_eq!(server.engine().snapshot().clients, 0);
        assert_ne!(first, second);
        Ok(())
    }

    struct MaintenanceSigner(PeerId);
    impl Signer for MaintenanceSigner {
        fn identity(&self) -> PeerId {
            self.0
        }
        fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
            Err(Error::PermissionDenied)
        }
    }
    struct MaintenanceEntropy;
    impl Entropy for MaintenanceEntropy {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Entropy)
        }
    }
    #[derive(Default)]
    struct ReadWake(tokio::sync::Notify);
    impl Wake for ReadWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.notify_one();
        }
    }
    struct IgnoreAddress;
    impl AddressStore for IgnoreAddress {
        fn cache_address(&mut self, _: AddressWrite) {}
    }
    #[tokio::test(flavor = "current_thread")]
    async fn identity_output_fence_writes_original_and_leaves_input_unread()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = PeerId([1; 32]);
        let engine = Engine::new(local, gnunet_transport::Limits::default())?;
        let mut server = Server::new(engine, 1, 65535)?;
        let (native, mut remote) = crate::test_support::pair().await?;
        let id = server.admit(native)?;
        let slot = server.clients.slot_of(&id).ok_or(Error::Stale)?;
        let source = server.dv_attach_source(local, Instant::now())?;
        let original = [0, 4, 4, 230];
        server.pending_frame = Some((id, OwnedFrame::new(original.to_vec()).into()));
        remote.write_all(&original).await?;
        let mut store = IgnoreAddress;
        let mut actual = [0; 4];
        server.dv_begin_retire_source(&source)?;
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                biased;
                result = poll_fn(|cx| server.poll_identity_outputs(cx, &mut store)) => {
                    result?;
                    Err("retiring DV source completed the replacement fence".into())
                }
                result = remote.read_exact(&mut actual) => {
                    result?;
                    Ok::<(), Box<dyn std::error::Error>>(())
                }
            }
        })
        .await??;
        server.dv_retire_source(&source)?;
        poll_fn(|cx| server.poll_identity_outputs(cx, &mut store)).await?;
        assert_eq!(actual, original);
        assert!(server.pending_frame.is_none());
        assert!(server.clients[slot].io.frame().is_none());
        assert_eq!(
            server.clients[slot].io.written_cursor(),
            original.len() as u64
        );
        Ok(())
    }
    #[tokio::test(flavor = "current_thread")]
    async fn idle_application_has_no_first_frame_deadline_but_partial_progress_keeps_original_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = PeerId([0x45; 32]);
        let mut signer = MaintenanceSigner(local);
        let mut entropy = MaintenanceEntropy;
        let mut store = IgnoreAddress;
        let native = NativeLimits {
            lifetime: Duration::from_secs(2),
            input: Duration::from_millis(120),
            output: Duration::from_secs(1),
        };
        let mut server = Server::new_with_native(
            Engine::new(local, gnunet_transport::Limits::default())?,
            2,
            65535,
            native,
        )?;
        let (connection, mut application) = crate::test_support::pair().await?;
        let application_id = server.admit(connection)?;
        let application_slot = server
            .clients
            .slot_of(&application_id)
            .ok_or(Error::Stale)?;
        let application_lease = server.clients[application_slot].lease();
        // Drive the actual empty socket beyond the configured partial-input
        // interval. Neither an INIT nor fabricated role declaration is sent.
        assert!(
            tokio::time::timeout(
                native.input * 2,
                server.step(None, 100, &mut signer, &mut entropy, &mut store)
            )
            .await
            .is_err()
        );
        assert_eq!(server.engine.snapshot().clients, 1);
        assert_eq!(server.clients[application_slot].lease(), application_lease);
        assert!(server.clients[application_slot].input().is_none());
        assert!(server.take_native_retirement().is_none());
        use gnunet_wire::official::transport_application::{PREFERENCE_BYTES, Preference, Request};
        let mut preference = [0; PREFERENCE_BYTES];
        Request::Suggest(Preference {
            peer: [0x46; 32],
            priority: 0,
            bandwidth: 0,
        })
        .encode(&mut preference)?;
        // A new owner must be notified by the parked read without polling the
        // server again or relying on its deadline timer.
        let wake = Arc::new(ReadWake::default());
        assert!(
            server
                .poll_step(
                    &mut Context::from_waker(&wake.clone().into()),
                    None,
                    100,
                    &mut signer,
                    &mut entropy,
                    &mut store,
                )
                .is_pending()
        );
        application.write_all(&preference).await?;
        tokio::time::timeout(Duration::from_secs(1), wake.0.notified()).await?;
        tokio::time::timeout(Duration::from_secs(1), async {
            while server.engine.snapshot().application_suggestions == 0 {
                server
                    .step(None, 100, &mut signer, &mut entropy, &mut store)
                    .await?;
            }
            Ok::<_, Error>(())
        })
        .await??;
        assert_eq!(server.engine.snapshot().application_suggestions, 1);
        assert_eq!(server.clients[application_slot].id, application_id);
        assert_eq!(server.clients[application_slot].lease(), application_lease);
        assert!(server.clients[application_slot].input().is_none());

        let (connection, mut partial) = crate::test_support::pair().await?;
        let partial_id = server.admit(connection)?;
        let partial_slot = server.clients.slot_of(&partial_id).ok_or(Error::Stale)?;
        let partial_lease = server.clients[partial_slot].lease();
        partial.write_all(&preference[..1]).await?;
        server
            .step(None, 100, &mut signer, &mut entropy, &mut store)
            .await?;
        let original = server.clients[partial_slot]
            .input()
            .ok_or(Error::NotReady)?;
        tokio::time::sleep_until(
            original
                .checked_sub(native.input / 2)
                .ok_or(Error::Overflow)?,
        )
        .await;
        partial.write_all(&preference[1..2]).await?;
        server
            .step(None, 100, &mut signer, &mut entropy, &mut store)
            .await?;
        assert_eq!(server.clients[partial_slot].input(), Some(original));
        assert_eq!(server.clients[partial_slot].lease(), partial_lease);
        // Actual header progress is not a new timeout. The old native target
        // closes only that physical source, retaining the valid application.
        tokio::time::sleep_until(original).await;
        server
            .step(None, 100, &mut signer, &mut entropy, &mut store)
            .await?;
        let retired = server.take_native_retirement().ok_or(Error::NotReady)?;
        assert_eq!(retired.client, partial_id);
        assert!(matches!(retired.cause, RetirementCause::NativeDeadline));
        assert_eq!(retired.input, Some(original));
        assert_eq!(retired.lease, partial_lease);
        assert!(retired.observed >= original && retired.observed < partial_lease);
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), partial.read(&mut byte)).await??,
            0
        );
        assert_eq!(server.engine.snapshot().clients, 1);
        assert_eq!(server.engine.snapshot().application_suggestions, 1);
        assert_eq!(server.clients[application_slot].id, application_id);
        assert_eq!(server.clients[application_slot].lease(), application_lease);
        server.shutdown()?;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), application.read(&mut byte)).await??,
            0
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_deadlines_keep_admission_order_and_leave_no_bound_in_reused_slots()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = PeerId([0x45; 32]);
        let engine = Engine::new(local, gnunet_transport::Limits::default())?;
        let mut foreign = Engine::new(local, gnunet_transport::Limits::default())?;
        let foreign_id = foreign.accept()?;
        let (socket, _first) = crate::test_support::pair().await?;
        let (other, _second) = crate::test_support::pair().await?;
        let mut server = Server::new(engine, 2, 65535)?;
        let first = server.admit(socket)?;
        let first_slot = server.clients.slot_of(&first).ok_or(Error::Stale)?;
        let second = server.admit(other)?;
        let second_slot = server.clients.slot_of(&second).ok_or(Error::Stale)?;
        assert_eq!(first.diagnostic(), foreign_id.diagnostic());
        assert_eq!(server.close_client(&foreign_id), Err(Error::Stale));
        assert_eq!(server.engine.close(&foreign_id), Err(Error::Stale));

        let now = Instant::now();
        let earlier = now
            .checked_sub(Duration::from_secs(2))
            .ok_or(Error::Overflow)?;
        let later = now
            .checked_sub(Duration::from_secs(1))
            .ok_or(Error::Overflow)?;
        server.clients.start_input(first_slot, later, None);
        server.clients.set_output(second_slot, Some(earlier));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            server.poll_native_guard(&mut cx)?,
            Some(NativeGuardEvent::SourceRetired(id)) if id == first
        ));
        let retired = server.take_native_retirement().ok_or(Error::NotReady)?;
        assert_eq!(retired.input, Some(later));

        let (socket, _replacement) = crate::test_support::pair().await?;
        let replacement = server.admit(socket)?;
        let replacement_slot = server.clients.slot_of(&replacement).ok_or(Error::Stale)?;
        assert_eq!(server.close_client(&first), Err(Error::Stale));
        assert!(matches!(
            server.poll_native_guard(&mut cx)?,
            Some(NativeGuardEvent::SourceRetired(id)) if id == second
        ));
        let retired = server.take_native_retirement().ok_or(Error::NotReady)?;
        assert_eq!(retired.output, Some(earlier));
        server.clients.set_output(replacement_slot, Some(earlier));
        server.clients.set_output(replacement_slot, None);
        assert!(server.poll_native_guard(&mut cx)?.is_none());
        assert_eq!(server.clients[replacement_slot].id, replacement);
        server.shutdown()?;
        Ok(())
    }
}

// Exact active gnunet-service-transport.c SERVICE_MAIN handler table. Unknown
// tolerance is determined before domain decoding; it cannot swallow Unsupported
// from an active handler or a malformed encapsulated peer message.
