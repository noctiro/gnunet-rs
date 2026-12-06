//! Actual original MQ ownership. A peer's frame/result stays on that physical
//! source; output capacity is preflighted before any actual cache mutation.
use crate::dispatch;
use gnunet_namecache::{Cache, Change, Stats};
use gnunet_resources::{PackedSlot, PackedSlotSet};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection},
    clock::ClockSubscription,
    framing::{
        Accounting, Budget, Class, Framed, Limits as FrameLimits, ReadStep, ReceiveLayout,
        ReceiveStorage,
    },
    readiness::FramedSources,
    service::{Listener, PeerAddress, ShutdownMode},
};
use gnunet_types::{Duration as LogicalDuration, Error as Fault};
use gnunet_wire::official::{
    AbsoluteTime,
    message_type::NAMECACHE_BLOCK_CACHE,
    namecache::{BLOCK_PREFIX, MAX_WIRE_BLOCK_BYTES, QUERY_MESSAGE_LEN, RESULT_LEN, Request},
};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
mod metrics;
mod storage;
#[cfg(test)]
mod tests;
mod types;
pub use metrics::Metrics;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use storage::CompletedWork;
use storage::Storage;
pub use types::*;
#[derive(Clone, Copy)]
struct Origin {
    client: u64,
    write: u64,
    rid: u32,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Input {
    Available,
    WaitStorage,
    WaitOutput,
    Committing,
}

const RECEIVE_STORAGE: ReceiveStorage =
    ReceiveStorage::TransferSelected(&[ReceiveLayout::large(NAMECACHE_BLOCK_CACHE, 0)]);

enum Dispatch {
    Ignored,
    WaitOutput,
    Accepted(Origin, Option<(dispatch::Receipt, Option<Change>)>),
}

struct Peer {
    client: Client,
    io: Framed<Origin>,
    next_write: u64,
    input: Input,
    read_first: bool,
}
struct PendingMutation {
    slot: PackedSlot,
    origin: Origin,
    reply: dispatch::Receipt,
}
/// Caller-driven NAMECACHE service with volatile or durable storage.
pub struct Server {
    storage: Storage,
    limits: Limits,
    ports: Ports,
    peers: FramedSources<Peer>,
    storage_waiters: PackedSlotSet,
    waiter_cursor: usize,
    domain: Rc<Domain>,
    next_client: u64,
    accept: AcceptState,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    next_sweep: AbsoluteTime,
    timer: Option<Pin<Box<Sleep>>>,
    listener_cursor: usize,
    accept_first: bool,
    shutdown: Option<ShutdownMode>,
    report: Report,
    metrics: Metrics,
    yield_due: bool,
}

fn sweep_deadline(now: AbsoluteTime, interval: Duration) -> Result<AbsoluteTime, Fault> {
    let delay = u64::try_from(interval.as_micros()).map_err(|_| Fault::Overflow)?;
    now.after(LogicalDuration(delay))
}

impl Limits {
    fn framing(self) -> FrameLimits {
        FrameLimits {
            frame_bytes: self.frame_bytes,
            ordinary: Budget {
                frames: self.output_frames,
                bytes: self.output_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: self.io_slice_bytes,
        }
    }
    fn validate(self) -> Result<(), Fault> {
        self.framing().validate()?;
        if self.clients == 0
            || self.clients > 1024
            || self.output_frames > 4096
            || self.frame_bytes < QUERY_MESSAGE_LEN
            || self.output_bytes < self.frame_bytes
        {
            return Err(Fault::Capacity);
        }
        // One frame's worth of receive storage and one of shared output backing.
        let per_client = self
            .output_bytes
            .checked_add(2 * self.frame_bytes)
            .ok_or(Fault::Overflow)?;
        self.clients
            .checked_mul(per_client)
            .ok_or(Fault::Overflow)?;
        for d in [
            self.first_input,
            self.input_lifetime,
            self.output_lifetime,
            self.maintenance_interval,
        ] {
            if d.is_zero()
                || u64::try_from(d.as_micros()).is_err()
                || Instant::now().checked_add(d).is_none()
            {
                return Err(Fault::Deadline);
            }
        }
        Ok(())
    }
}
impl Server {
    /// Consume an actual cache and supplied shared clock/service policy. This
    /// allocates bounded owner metadata but opens no socket or filesystem.
    pub fn new(cache: Cache, limits: Limits, ports: Ports) -> Result<Self, Error> {
        limits.validate()?;
        Self::with_storage(Storage::memory(cache), limits, ports)
    }

    fn with_storage(storage: Storage, limits: Limits, ports: Ports) -> Result<Self, Error> {
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
        let sample = ports.clock.sample().map_err(Error::Clock)?;
        let next_sweep = sweep_deadline(sample.now, limits.maintenance_interval)?;
        Ok(Self {
            storage,
            limits,
            ports,
            peers: FramedSources::new(limits.clients)?,
            storage_waiters: PackedSlotSet::new(limits.clients)?,
            waiter_cursor: 0,
            domain: Rc::new(Domain),
            next_client: 0,
            accept: AcceptState::default(),
            subscription,
            revision: sample.revision,
            next_sweep,
            timer: None,
            listener_cursor: 0,
            accept_first: false,
            shutdown: None,
            report: Report::default(),
            metrics: Metrics::default(),
            yield_due: false,
        })
    }
    /// Recover the selected backend before serving any request. Persistent
    /// backends hold their original writer lease until storage retirement.
    /// Drive local file recovery to completion before retiring the service:
    /// the blocking operation may already have started when its waiter drops.
    ///
    /// # Errors
    /// Fails on invalid limits, clock or storage errors, including a busy
    /// writer or invalid persisted state.
    pub async fn open(
        backend: &Backend,
        cache_limits: gnunet_namecache::Limits,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if cache_limits.block_bytes > MAX_WIRE_BLOCK_BYTES.min(limits.frame_bytes - BLOCK_PREFIX) {
            return Err(Fault::Capacity.into());
        }
        let now = || {
            ports
                .clock
                .sample()
                .map(|sample| sample.now)
                .map_err(Error::Clock)
        };
        let storage = match backend {
            Backend::Memory => Storage::memory(Cache::new(cache_limits)?),
            Backend::Local(local) => {
                Storage::open_local(local.clone(), cache_limits, now()?).await?
            }
            #[cfg(feature = "postgres")]
            Backend::Postgres(settings) => {
                Storage::open_postgres(settings, cache_limits, now()?).await?
            }
        };
        Self::with_storage(storage, limits, ports)
    }
    /// Actual source counters, without packet or ciphertext dumps.
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Cache allocation summary, sampled at submission while storage is busy.
    pub fn cache_stats(&self) -> Stats {
        self.storage.stats()
    }
    /// Actual official handler/callback observations, distinct from cache bytes
    /// and native write totals. Reading never grants a result or mutates state.
    #[must_use]
    pub const fn metrics(&self) -> Metrics {
        self.metrics
    }
    /// Canonical acceptance and access checks precede frame allocation. A fault
    /// on this unadmitted source never closes another source or mutates cache.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<Client>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for d in diagnostics {
            observe(Event::Socket(
                gnunet_service_runtime::accepted::SocketEvent::Diagnostic(d),
            ));
        }
        let allowed = match address {
            PeerAddress::Tcp(p) => self.ports.options.access.allows(p.ip()),
            PeerAddress::Unix => match self.ports.unix.allows(&connection) {
                Ok(v) => v,
                Err(error) => {
                    drop(connection);
                    observe(Event::AdmissionIo { address, error });
                    return Ok(None);
                }
            },
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        let attempt = (|| -> Result<Client, Fault> {
            if self.shutdown.is_some() {
                return Err(Fault::Closed);
            }
            let first = Instant::now()
                .checked_add(self.limits.first_input)
                .ok_or(Fault::Overflow)?;
            let serial = self.next_client.checked_add(1).ok_or(Fault::Overflow)?;
            let slot = self.peers.insert(first, |slot| {
                self.storage_waiters.reserve(slot)?;
                Ok(Peer {
                    client: Client {
                        domain: Rc::clone(&self.domain),
                        serial,
                        slot,
                    },
                    io: Framed::with_receive_storage(
                        connection,
                        self.limits.framing(),
                        RECEIVE_STORAGE,
                    )?,
                    next_write: 0,
                    input: Input::Available,
                    read_first: false,
                })
            })?;
            Ok(Client {
                domain: Rc::clone(&self.domain),
                serial,
                slot,
            })
        })();
        let client = match attempt {
            Ok(client) => client,
            Err(reason) => {
                observe(Event::AdmissionFault { address, reason });
                return Ok(None);
            }
        };
        self.next_client = client.serial;
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client.clone()));
        Ok(Some(client))
    }
    fn close_index(
        &mut self,
        index: PackedSlot,
        cause: CloseCause,
        observe: &mut impl FnMut(Event),
    ) {
        if let Some(mut peer) = self.peers.remove(index) {
            peer.io.retire();
            self.storage_waiters.remove(index);
            if self.peers.is_empty() {
                self.storage_waiters.clear();
                self.waiter_cursor = 0;
            } else {
                self.storage_waiters.reclaim(self.peers.extent());
            }
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed {
                client: peer.client,
                cause,
            });
        }
    }
    /// Physically retire only this original source, without a cache rollback or
    /// invented cancel frame. Already committed memory effects remain actual.
    pub fn close(&mut self, client: &Client, observe: &mut impl FnMut(Event)) -> Result<(), Error> {
        if !self
            .peers
            .get(client.slot)
            .is_some_and(|peer| peer.client == *client)
        {
            return Err(Fault::Stale.into());
        }
        self.close_index(client.slot, CloseCause::Shutdown, observe);
        Ok(())
    }
    /// Stop original sockets independently of clock/Resolver availability.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event)) {
        self.shutdown = Some(ShutdownMode::Immediate);
        while let Some(slot) = self.peers.last_slot() {
            self.close_index(slot, CloseCause::Shutdown, observe);
        }
    }
    /// Stop new admission. Soft drains already complete input and retained FIFO
    /// output; it does not read a new request or prolong the caller's grace.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) && self.shutdown != Some(mode) {
            self.shutdown = Some(mode);
            if mode == ShutdownMode::Soft {
                self.peers.schedule_all();
            }
        }
    }
    fn settle_input(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        peer.input = Input::Available;
        self.peers.settled_input(slot)
    }
    fn process(
        &mut self,
        i: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Fault> {
        // Existing output may still drain while the single storage owner commits.
        let peer = self.peers.get_mut(i).ok_or(Fault::Stale)?;
        let Some(store) = self.storage.ready_mut()? else {
            peer.input = Input::WaitStorage;
            self.storage_waiters.insert_reserved(i);
            return Ok(false);
        };
        let metrics = &mut self.metrics;
        let frame_limit = self.limits.frame_bytes;
        let tolerant = self.ports.options.tolerant;
        let client = peer.client.serial;
        let write = peer.next_write;
        let disposition = peer
            .io
            .with_frame_input_and_send_queue(|mut input, mut queue| {
                let request = match Request::decode(input.bytes()) {
                    Ok(request) => request,
                    Err(Fault::Unsupported) if tolerant => return Ok(Dispatch::Ignored),
                    Err(error) => return Err(error),
                };
                let origin = Origin {
                    client,
                    write: write.checked_add(1).ok_or(Fault::Overflow)?,
                    rid: request.request_id(),
                };
                if !matches!(request, Request::Lookup { .. })
                    && !dispatch::reserve(&mut queue, RESULT_LEN, frame_limit)?
                {
                    return Ok(Dispatch::WaitOutput);
                }
                let mutation = match request {
                    Request::Lookup { rid, query } => {
                        let receipt =
                            match dispatch::Lookup::from_cache(&mut store.cache, rid, query, now) {
                                dispatch::Lookup::Answer(lookup) => {
                                    if !lookup.enqueue(
                                        &mut queue,
                                        origin,
                                        frame_limit,
                                        |event| metrics.observe(event),
                                    )? {
                                        return Ok(Dispatch::WaitOutput);
                                    }
                                    None
                                }
                                dispatch::Lookup::Expired(lookup) => {
                                    if !dispatch::reserve(&mut queue, BLOCK_PREFIX, frame_limit)? {
                                        return Ok(Dispatch::WaitOutput);
                                    }
                                    let (reply, change) = lookup.retire(&mut store.cache)?;
                                    metrics.observe(dispatch::Observation::Lookup);
                                    Some((reply, Some(change)))
                                }
                            };
                        return Ok(Dispatch::Accepted(origin, receipt));
                    }
                    Request::Cache { block: [], .. } => {
                        dispatch::Mutation::Cache([].as_slice().into())
                    }
                    Request::Cache { .. } => {
                        input.skip_prefix(BLOCK_PREFIX)?;
                        dispatch::Mutation::Cache(input)
                    }
                    Request::Delete { query, .. } => dispatch::Mutation::Delete(query),
                };
                let receipt = dispatch::mutate(&mut store.cache, origin.rid, mutation, |event| {
                    metrics.observe(event)
                })?;
                Ok(Dispatch::Accepted(origin, Some(receipt)))
            })
            .ok_or(Fault::NotReady)??;

        // A moved backing already advanced RX. Keep the command's original
        // deadline active until its reply has been admitted, including SQL waits.
        let (origin, mutation) = match disposition {
            Dispatch::Ignored => {
                peer.io.release_frame();
                self.settle_input(i)?;
                return Ok(true);
            }
            Dispatch::WaitOutput => {
                peer.input = Input::WaitOutput;
                return Ok(false);
            }
            Dispatch::Accepted(origin, mutation) => {
                peer.io.release_frame();
                (origin, mutation)
            }
        };
        self.report.handled = self.report.handled.saturating_add(1);
        match mutation {
            None => self.finish_queue(i, origin, observe)?,
            Some((reply, change)) => {
                let pending = PendingMutation {
                    slot: i,
                    origin,
                    reply,
                };
                let pending = if let Some(change) = change {
                    let Some(pending) = self.storage.record(change, pending)? else {
                        peer.input = Input::Committing;
                        return Ok(true);
                    };
                    pending
                } else {
                    pending
                };
                self.finish_request(pending, observe)?;
            }
        }
        Ok(true)
    }

    fn finish_request(
        &mut self,
        pending: PendingMutation,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Fault> {
        let PendingMutation {
            slot,
            origin,
            reply,
        } = pending;
        if matches!(reply.kind, dispatch::ReceiptKind::ExpiredLookup) {
            self.record_expiry(1, observe);
        }
        let Some(peer) = self
            .peers
            .get_mut(slot)
            .filter(|p| p.client.serial == origin.client)
        else {
            return Ok(());
        };
        if let dispatch::ReceiptKind::Mutation { delete, result } = reply.kind {
            observe(Event::Result {
                client: peer.client.clone(),
                rid: origin.rid,
                delete,
                result,
            });
        }
        peer.io
            .enqueue_owned(reply.frame, origin, Class::Ordinary)
            .map_err(|e| e.reason)?;
        self.finish_queue(slot, origin, observe)
    }

    fn finish_queue(
        &mut self,
        slot: PackedSlot,
        origin: Origin,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Fault> {
        let peer = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        let resume = peer.input == Input::Committing;
        peer.next_write = origin.write;
        let client = peer.client.clone();
        self.peers.arm_output(slot, self.limits.output_lifetime)?;
        self.settle_input(slot)?;
        observe(Event::Queued {
            client,
            rid: origin.rid,
            write: origin.write,
        });
        if resume {
            self.peers.schedule(slot);
        }
        Ok(())
    }

    fn record_expiry(&mut self, count: usize, observe: &mut impl FnMut(Event)) {
        self.report.expired = self
            .report
            .expired
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if count != 0 {
            observe(Event::Expired { count });
        }
    }

    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    fn poll_commit(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<bool, Error>> {
        let Some(work) = std::task::ready!(self.storage.poll(cx))? else {
            return Poll::Ready(Ok(false));
        };
        match work {
            CompletedWork::Expiry { cutoff, removed } => {
                if removed == 0 {
                    self.next_sweep = sweep_deadline(cutoff, self.limits.maintenance_interval)?;
                }
                self.record_expiry(removed, observe);
            }
            CompletedWork::Request(pending) => {
                let slot = pending.slot;
                if self
                    .peers
                    .get(slot)
                    .is_some_and(|peer| peer.client.serial == pending.origin.client)
                    && self.peers.expired(slot)
                {
                    self.close_index(slot, CloseCause::Deadline, observe);
                }
                if let Err(error) = self.finish_request(pending, observe) {
                    self.close_index(slot, CloseCause::Protocol(error), observe);
                }
            }
        }
        Poll::Ready(Ok(true))
    }
    fn dispatch_input(
        &mut self,
        slot: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        match self.process(slot, now, observe) {
            Ok(true) => Poll::Ready(Ok(Progress::Activity)),
            Ok(false) => Poll::Pending,
            Err(e) => {
                self.close_index(slot, CloseCause::Protocol(e), observe);
                Poll::Ready(Ok(Progress::Activity))
            }
        }
    }

    fn read_peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let peer = self.peers.get(i).ok_or(Fault::Stale)?;
        if peer.input != Input::Available {
            return Poll::Pending;
        }
        if peer.io.frame().is_some() {
            return self.dispatch_input(i, now, observe);
        }
        if self.shutdown.is_some() {
            return Poll::Pending;
        }
        match self.peers.get_mut(i).ok_or(Fault::Stale)?.io.poll_read(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.close_index(i, CloseCause::Io(e), observe);
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(ReadStep::Eof)) => {
                self.close_index(i, CloseCause::Eof, observe);
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(ReadStep::Progress { complete, .. })) => {
                self.peers
                    .received(i, complete, self.limits.input_lifetime)?;
                Poll::Ready(Ok(Progress::Activity))
            }
        }
    }
    fn write_peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        match self.peers.get_mut(i).ok_or(Fault::Stale)?.io.poll_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.close_index(i, CloseCause::Io(e), observe);
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(progress)) => {
                let peer = self.peers.get_mut(i).ok_or(Fault::Stale)?;
                if progress.origin.client != peer.client.serial {
                    self.close_index(i, CloseCause::Protocol(Fault::Stale), observe);
                    return Poll::Ready(Ok(Progress::Activity));
                }
                if progress.complete {
                    if peer.input == Input::WaitOutput {
                        peer.input = Input::Available;
                    }
                    self.report.written = self.report.written.saturating_add(1);
                    observe(Event::Written {
                        client: peer.client.clone(),
                        rid: progress.origin.rid,
                        write: progress.origin.write,
                    });
                }
                if peer.io.queued_frames() == 0 {
                    self.peers.settled_output(i)?;
                }
                Poll::Ready(Ok(Progress::Activity))
            }
        }
    }
    fn peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.peers.expired(i) {
            self.close_index(i, CloseCause::Deadline, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let peer = self.peers.get(i).ok_or(Fault::Stale)?;
        if self.shutdown.is_some()
            && peer.input != Input::Committing
            && peer.io.frame().is_none()
            && peer.io.queued_frames() == 0
        {
            self.close_index(i, CloseCause::Shutdown, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let read_first = peer.read_first;
        for direction in 0..2 {
            let reading = (direction == 0) == read_first;
            let step = if reading {
                self.read_peer(cx, i, now, observe)
            } else {
                self.write_peer(cx, i, observe)
            };
            if step.is_ready() {
                if let Some(peer) = self.peers.get_mut(i) {
                    peer.read_first = !reading;
                }
                return step;
            }
        }
        Poll::Pending
    }
    fn next_storage_waiter(&mut self) -> Option<PackedSlot> {
        let slot = self
            .storage_waiters
            .first_from(self.waiter_cursor)
            .or_else(|| self.storage_waiters.first())?;
        self.storage_waiters.remove(slot);
        self.waiter_cursor = slot.after();
        Some(slot)
    }

    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        now: AbsoluteTime,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if let Some((deadline, slot)) = self.peers.first_deadline()
            && Instant::now() >= deadline
        {
            self.close_index(slot, CloseCause::Deadline, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.storage.is_ready()
            && let Some(slot) = self.next_storage_waiter()
        {
            self.peers.get_mut(slot).ok_or(Fault::Stale)?.input = Input::Available;
            self.peers.schedule(slot);
        }
        let began = self.peers.begin(cx.waker());
        if began {
            while let Some((slot, wake)) = self.peers.next_ready() {
                let result = self.peer(&mut Context::from_waker(&wake), slot, now, observe);
                if result.is_ready() {
                    self.peers.schedule(slot);
                    return result;
                }
            }
        }
        if began && self.peers.has_ready()
            || self.storage.is_ready() && self.storage_waiters.first().is_some()
        {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || !self.accept.ready() || self.peers.is_full() {
            return Poll::Pending;
        }
        for n in 0..listeners.len() {
            let i = (self.listener_cursor + n) % listeners.len();
            match listeners[i].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => {
                    observe(Event::Socket(self.accept.failed(e)));
                    self.listener_cursor = (i + 1) % listeners.len();
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(a)) => {
                    self.listener_cursor = (i + 1) % listeners.len();
                    self.admit(a, observe)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown == Some(ShutdownMode::Immediate) {
            self.close_all(observe);
        }
        if self.shutdown.is_some() && self.peers.is_empty() {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if until.is_some_and(|u| Instant::now() >= u) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        let committed = match self.poll_commit(cx, observe) {
            Poll::Ready(result) => result?,
            Poll::Pending => false,
        };
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        let committed = false;
        match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Clock(e))),
            Poll::Ready(Ok(s)) => self.revision = s.revision,
            Poll::Pending => {}
        }
        let sample = self.ports.clock.sample().map_err(Error::Clock)?;
        self.revision = sample.revision;
        match self.subscription.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Clock(e))),
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Pending => {}
        }
        if !committed && sample.now >= self.next_sweep && self.storage.is_ready() {
            if let Some(count) = self.storage.expire(sample.now)? {
                self.record_expiry(count, observe);
                self.next_sweep = sweep_deadline(sample.now, self.limits.maintenance_interval)?;
            }
            return Poll::Ready(Ok(Progress::Activity));
        }
        for direction in 0..2 {
            let accepting = (direction == 0) == self.accept_first;
            let result = if accepting {
                self.accept(cx, listeners, observe)
            } else {
                self.poll_peers(cx, sample.now, observe)
            };
            if result.is_ready() {
                self.accept_first = !accepting;
                return result;
            }
        }
        let maintenance = if self.storage.is_ready() {
            Some(
                Instant::now()
                    .checked_add(Duration::from_micros(
                        self.next_sweep
                            .as_micros()
                            .saturating_sub(sample.now.as_micros()),
                    ))
                    .ok_or(Fault::Overflow)?,
            )
        } else {
            None
        };
        let target = until
            .into_iter()
            .chain(maintenance)
            .chain(self.peers.first_deadline().map(|(at, _)| at))
            .min();
        if let Some(target) = target {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
            if timer.deadline() != target {
                timer.as_mut().reset(target);
            }
            if timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        } else {
            self.timer = None;
        }
        Poll::Pending
    }
    /// One cancellation-safe bounded turn. Source errors physically close only
    /// that source. A shared clock failure is a process-port failure: all sources
    /// close independently before the original error reaches the foreground.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let result = self.poll_inner(cx, listeners, until, observe);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.close_all(observe);
        }
        if matches!(&result, Poll::Ready(Ok(Progress::Activity))) {
            self.yield_due = true;
        }
        result
    }
    /// Wait by polling this same owner. Dropping the future retains original
    /// RX/TX cursors and hard deadlines, without replay or source replacement.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        mut observe: impl FnMut(Event),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, until, &mut observe)).await
    }
    /// Wait for the last submitted storage change without closing storage.
    pub async fn finish_storage(&mut self, observe: impl FnMut(Event)) -> Result<(), Error> {
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        {
            let mut observe = observe;
            poll_fn(|cx| self.poll_commit(cx, &mut observe)).await?;
        }
        #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
        drop(observe);
        Ok(())
    }

    /// Close client sources, settle the last change and retire storage.
    /// On success the normal shutdown report includes any completed expiry.
    pub async fn retire_storage(&mut self, mut observe: impl FnMut(Event)) -> Result<(), Error> {
        self.close_all(&mut observe);
        self.finish_storage(observe).await?;
        self.storage.close().await?;
        Ok(())
    }

    /// Immediately close all physical sources. The caller can then await any
    /// submitted storage operation and take a final report via this method.
    pub fn shutdown(&mut self, mut observe: impl FnMut(Event)) -> Shutdown {
        self.close_all(&mut observe);
        Shutdown {
            report: self.report,
            cache: self.cache_stats(),
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.close_all(&mut |_| {});
    }
}
