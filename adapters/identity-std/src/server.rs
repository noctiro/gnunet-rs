//! Actual source ownership, FIFO snapshots and original durable mutation receipts.
use crate::{Error, backend, snapshot, worker};
use gnunet_identity::{Change, ChangeKind, Code, Core, Decision, Mutation, Transaction};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection},
    clock::ClockSubscription,
    framing::{Accounting, Budget, Class, Framed, Limits as FrameLimits, OwnedFrame, ReadStep},
    service::{Listener, PeerAddress, ShutdownMode},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::identity::Request;
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;
mod output;
mod peers;
mod types;
use output::{Item, Output, Versions};
use peers::{Peer, Peers, Turn, Wait};
pub use types::*;
#[derive(Clone, Copy)]
struct Origin {
    client: u64,
    write: u64,
}
enum Input {
    Consumed,
    Park(Wait),
}
struct Pending {
    transaction: Transaction,
    job: worker::Job,
    client: Client,
    kind: ChangeKind,
    until: Instant,
}
/// Actual caller-driven native server. One separately started Worker and one
/// process clock are supplied explicitly. No hidden thread/task/Resolver exists.
pub struct Server<'worker> {
    core: Core,
    worker: &'worker mut worker::Worker,
    generation: u64,
    limits: Limits,
    ports: Ports,
    peers: Peers,
    domain: Rc<Domain>,
    next_client: u64,
    pending: Option<Pending>,
    accept: AcceptState,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    timer: Option<Pin<Box<Sleep>>>,
    class: usize,
    listener_cursor: usize,
    versions: Versions,
    report: Report,
    shutdown: Option<ShutdownMode>,
    yield_due: bool,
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
            || self.output_items == 0
            || self.output_items > 4096
            || self.retained_versions < 2
            || self.retained_versions > 4096
            || self.snapshot_body_bytes < snapshot::EMPTY_BYTES
            || self.snapshot_body_bytes > backend::Limits::MAX_BODY_BYTES
        {
            return Err(Fault::Capacity);
        }
        for d in [
            self.first_input,
            self.input_lifetime,
            self.output_lifetime,
            self.storage_lifetime,
        ] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Fault::Deadline);
            }
        }
        Ok(())
    }
}
impl<'worker> Server<'worker> {
    /// Consume the actual pure inventory and borrow its separately started worker.
    /// Validation/allocation performs no socket operation or worker creation.
    pub fn new(
        core: Core,
        worker: &'worker mut worker::Worker,
        generation: u64,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if worker.namespace() != backend::Namespace::Identity {
            return Err(Fault::Authentication.into());
        }
        let sample = ports.clock.sample().map_err(Error::Clock)?;
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
        let maximum_items = limits
            .clients
            .checked_mul(limits.output_items)
            .ok_or(Fault::Overflow)?;
        let versions = Versions::new(limits.retained_versions, maximum_items)?;
        Ok(Self {
            core,
            worker,
            generation,
            limits,
            ports,
            peers: Peers::new(limits.clients)?,
            domain: Rc::new(Domain { _private: 0 }),
            next_client: 0,
            pending: None,
            accept: AcceptState::default(),
            subscription,
            revision: sample.revision,
            timer: None,
            class: 0,
            listener_cursor: 0,
            versions,
            report: Report::default(),
            shutdown: None,
            yield_due: false,
        })
    }
    /// Public current source/mutation counters; no key/name/snapshot diagnostics.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Canonical acceptance and access policy precede private frame allocation.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<Client>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for diagnostic in diagnostics {
            observe(Event::Socket(
                gnunet_service_runtime::accepted::SocketEvent::Diagnostic(diagnostic),
            ));
        }
        let allowed = match address {
            PeerAddress::Tcp(p) => self.ports.options.access.allows(p.ip()),
            PeerAddress::Unix => self
                .ports
                .unix
                .admits(&connection, |event| observe(Event::Socket(event))),
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(address));
            return Ok(None);
        }
        if self.shutdown.is_some() {
            drop(connection);
            return Err(Fault::Closed.into());
        }
        let first_until = Instant::now()
            .checked_add(self.limits.first_input)
            .ok_or(Fault::Overflow)?;
        let serial = self.next_client.checked_add(1).ok_or(Fault::Overflow)?;
        let client = self.peers.insert(first_until, |slot| {
            Ok(Peer {
                client: Client {
                    domain: self.domain.clone(),
                    serial,
                    slot,
                },
                io: Framed::new(connection, self.limits.framing())?,
                output: Output::new(self.limits.output_items),
                monitor: false,
                next_write: 0,
                turn: Turn::Write,
            })
        })?;
        self.next_client = serial;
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
        let inventory_waiting = self.peers.inventory_blocked_at().is_some();
        if let Some(mut peer) = self.peers.remove(index) {
            peer.io.retire(); // physical original socket fence first, no clock.
            if inventory_waiting && self.peers.inventory_blocked_at().is_none() {
                self.core.clear_snapshot_release_waker();
            }
            peer.output.discard(&mut self.versions);
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed {
                client: peer.client,
                cause,
            });
        }
    }
    /// Physically retire this exact original source; an admitted mutation keeps
    /// its original worker/transaction through the actual persistence outcome.
    pub fn close(&mut self, client: &Client, observe: &mut impl FnMut(Event)) -> Result<(), Error> {
        let i = self.peers.find(client).ok_or(Fault::Stale)?;
        self.close_index(i, CloseCause::Shutdown, observe);
        Ok(())
    }
    /// Independent actual source closure without consulting clock/Resolver ports.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event)) {
        self.shutdown = Some(ShutdownMode::Immediate);
        self.worker.request_stop();
        while let Some(slot) = self.peers.last_slot() {
            self.close_index(slot, CloseCause::Shutdown, observe);
        }
    }
    /// Stop admission, preserving original FIFO/debt. Soft closes idle monitors
    /// and waits existing finite source/mutation output; outer owner sets grace.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) && self.shutdown != Some(mode) {
            self.shutdown = Some(mode);
            if self.peers.inventory_blocked_at().is_some() {
                self.core.clear_snapshot_release_waker();
            }
            if mode == ShutdownMode::Soft {
                self.peers.schedule_all();
            }
        }
    }
    fn queue(&mut self, i: PackedSlot, item: Item, observe: &mut impl FnMut(Event)) -> bool {
        let Some(peer) = self.peers.get_mut(i) else {
            return false;
        };
        if peer.output.push(item, &mut self.versions).is_err() {
            self.close_index(i, CloseCause::Capacity, observe);
            return false;
        }
        if self
            .peers
            .arm_output(i, self.limits.output_lifetime)
            .is_err()
        {
            self.close_index(i, CloseCause::Deadline, observe);
            return false;
        }
        self.peers.schedule(i);
        true
    }
    fn result(&mut self, i: PackedSlot, code: Code, observe: &mut impl FnMut(Event)) {
        let client = self.peers.get(i).map(|p| p.client.clone());
        if self.queue(i, Item::Code(code), observe)
            && let Some(client) = client
        {
            observe(Event::Result { client, code });
        }
    }
    fn unblock_inventory(&mut self) {
        if self.peers.inventory_blocked_at().is_some() {
            self.core.clear_snapshot_release_waker();
            self.peers.inventory_changed();
        }
    }
    fn process(&mut self, i: PackedSlot, observe: &mut impl FnMut(Event)) -> Result<Input, Error> {
        let peer = self.peers.get(i).ok_or(Fault::Stale)?;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.client == peer.client)
        {
            return Ok(Input::Park(Wait::Storage));
        }
        let input = peer.io.frame().ok_or(Fault::NotReady)?;
        let request = match Request::decode(input) {
            Ok(r) => r,
            Err(Fault::Unsupported) if self.ports.options.tolerant => {
                self.peers.release_input(i)?;
                return Ok(Input::Consumed);
            }
            Err(e) => return Err(e.into()),
        };
        let mutation = match request {
            Request::Start => {
                let current = self.core.snapshot();
                if let Some(peer) = self.peers.get_mut(i) {
                    peer.monitor = true;
                }
                self.queue(
                    i,
                    Item::Initial {
                        snapshot: current,
                        index: 0,
                    },
                    observe,
                );
                None
            }
            Request::Lookup { name } | Request::LookupSuffix { name } => {
                let suffix = matches!(request, Request::LookupSuffix { .. });
                let found = self.core.lookup(name, suffix)?;
                if let Some(index) = found {
                    let current = self.core.snapshot();
                    self.queue(
                        i,
                        Item::Update {
                            snapshot: current,
                            index,
                            deleted: false,
                        },
                        observe,
                    );
                } else {
                    self.result(i, Code::NOT_FOUND, observe);
                }
                None
            }
            Request::Create { name, key } => Some(Mutation::Create { name, key }),
            Request::Rename { old, new } => Some(Mutation::Rename { old, new }),
            Request::Delete { name } => Some(Mutation::Delete { name }),
        };
        if let Some(mutation) = mutation {
            if self.pending.is_some() {
                return Ok(Input::Park(Wait::Storage));
            }
            // Sample before preparing so an external release during a failed
            // attempt is visible and rollback of this attempt is not a release.
            let retained = self.core.retained_snapshot_bytes();
            let prepared = self.core.begin(mutation).map_err(Error::from);
            match prepared.and_then(|decision| self.mutation(i, decision, observe)) {
                Err(Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                    return Ok(Input::Park(Wait::Inventory { retained }));
                }
                result => result?,
            }
        }
        if self.peers.get(i).is_some() {
            self.peers.release_input(i)?;
        }
        Ok(Input::Consumed)
    }
    fn mutation(
        &mut self,
        i: PackedSlot,
        decision: Decision,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let transaction = match decision {
            Decision::Immediate(code) => {
                self.result(i, code, observe);
                return Ok(());
            }
            Decision::Prepared(t) => t,
        };
        let stage = self.core.staged().ok_or(Fault::Stale)?;
        let kind = stage.kind;
        let body = match snapshot::prepare(stage.after, self.limits.snapshot_body_bytes) {
            Ok(b) => b,
            Err(e) => {
                if let Err(cleanup) = self.core.abort(&transaction, Code::UNKNOWN) {
                    observe(Event::CleanupFailed(cleanup));
                }
                return Err(e.into());
            }
        };
        let until = match Instant::now().checked_add(self.limits.storage_lifetime) {
            Some(u) => u,
            None => {
                let _abort = self.core.abort(&transaction, Code::UNKNOWN);
                return Err(Fault::Overflow.into());
            }
        };
        let job = match self.worker.submit(self.generation, body) {
            Ok(job) => job,
            Err((error, _body)) => {
                if let Err(cleanup) = self.core.abort(&transaction, Code::UNKNOWN) {
                    observe(Event::CleanupFailed(cleanup));
                }
                return Err(error.into());
            }
        };
        let client = self.peers.get(i).ok_or(Fault::Stale)?.client.clone();
        self.pending = Some(Pending {
            transaction,
            job: job.clone(),
            client: client.clone(),
            kind,
            until,
        });
        self.core
            .queued(&self.pending.as_ref().ok_or(Fault::Stale)?.transaction)?;
        self.report.submitted = self.report.submitted.saturating_add(1);
        observe(Event::StorageQueued { client, job, kind });
        Ok(())
    }
    fn mutation_result(&mut self, pending: &Pending, observe: &mut impl FnMut(Event)) {
        if let Some(slot) = self.peers.find(&pending.client) {
            self.result(slot, Code::NONE, observe);
        }
    }
    fn apply_change(
        &mut self,
        p: Pending,
        change: Change,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let current = change.after.revision();
        if matches!(change.kind, ChangeKind::Create) {
            self.mutation_result(&p, observe);
        }
        let (snapshot, index, deleted) = match change.kind {
            ChangeKind::Create | ChangeKind::Rename => {
                (change.after, change.after_index.ok_or(Fault::Stale)?, false)
            }
            ChangeKind::Delete => (
                change.before,
                change.before_index.ok_or(Fault::Stale)?,
                true,
            ),
        };
        let mut at = 0;
        while let Some((slot, peer)) = self.peers.at(at) {
            if peer.monitor
                && !self.queue(
                    slot,
                    Item::Update {
                        snapshot: snapshot.clone(),
                        index,
                        deleted,
                    },
                    observe,
                )
            {
                // The closed row was replaced by the tail at this position.
                continue;
            }
            at += 1;
        }
        if !matches!(p.kind, ChangeKind::Create) {
            self.mutation_result(&p, observe);
        }
        self.enforce_versions(current, observe);
        Ok(())
    }
    fn completion(
        &mut self,
        c: worker::Completion,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let (job, result) = c.into_parts();
        let p = self.pending.take().ok_or(Fault::Stale)?;
        if job != p.job {
            self.pending = Some(p);
            return Err(Fault::Stale.into());
        }
        match result {
            Ok(committed) => {
                let expected = self.generation.checked_add(1).ok_or(Fault::Overflow)?;
                if committed.generation() != expected {
                    self.pending = Some(p);
                    return Err(Fault::OutcomeUnknown.into());
                }
                self.generation = expected;
                let change = match self.core.commit(&p.transaction) {
                    Ok(change) => change,
                    Err(error) => {
                        if let Err(cleanup) = self.core.unknown(&p.transaction) {
                            observe(Event::CleanupFailed(cleanup));
                        }
                        return Err(error.into());
                    }
                };
                self.report.committed = self.report.committed.saturating_add(1);
                observe(Event::Committed {
                    job,
                    generation: expected,
                    kind: p.kind,
                });
                self.apply_change(p, change, observe)?;
                self.unblock_inventory();
                Ok(())
            }
            Err(failure) => {
                let settled = if failure.exposure == backend::Exposure::Unknown {
                    self.core.unknown(&p.transaction)
                } else {
                    self.core.abort(&p.transaction, Code::UNKNOWN).map(|_| ())
                };
                if let Err(error) = settled {
                    observe(Event::CleanupFailed(error));
                }
                observe(Event::StorageFailed(failure.clone()));
                Err(Error::Storage(failure))
            }
        }
    }
    fn enforce_versions(&mut self, current: u64, observe: &mut impl FnMut(Event)) {
        // Requests only queue the current revision. A commit is the only
        // operation that can increase the number of distinct retained revisions.
        while let Some(oldest) = self.versions.oldest_excess(current) {
            let index = self
                .peers
                .iter()
                .find_map(|(slot, peer)| peer.output.holds(oldest).then_some(slot));
            let Some(i) = index else {
                return;
            };
            self.close_index(i, CloseCause::Capacity, observe);
        }
    }
    fn prepare(&mut self, i: PackedSlot, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        let peer = self.peers.get_mut(i).ok_or(Fault::Stale)?;
        let Some(front) = peer.output.front() else {
            return Ok(false);
        };
        let response = front.response()?;
        let size = response.encoded_len()?;
        if !peer.io.capacity(size, Class::Ordinary) {
            return Ok(false);
        }
        peer.io.reserve(size, Class::Ordinary)?;
        let mut bytes = Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(size).map_err(|_| Fault::Capacity)?;
        bytes.resize(size, 0);
        response.encode(&mut bytes)?;
        let write = peer.next_write.checked_add(1).ok_or(Fault::Overflow)?;
        let frame = OwnedFrame::new(core::mem::take(&mut *bytes));
        peer.io
            .enqueue_owned(
                frame,
                Origin {
                    client: peer.client.serial,
                    write,
                },
                Class::Ordinary,
            )
            .map_err(|e| e.reason)?;
        peer.next_write = write;
        peer.output.advance(&mut self.versions);
        observe(Event::Queued {
            client: peer.client.clone(),
            write,
        });
        Ok(true)
    }
    fn expire(&mut self, slot: PackedSlot, observe: &mut impl FnMut(Event)) -> bool {
        if !self.peers.expired(slot) {
            return false;
        }
        self.close_index(slot, CloseCause::Deadline, observe);
        true
    }

    fn peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.expire(i, observe) {
            return Poll::Ready(Ok(Progress::Activity));
        }
        let peer = self.peers.get(i).ok_or(Fault::Stale)?;
        if self.shutdown.is_some()
            && peer.output.is_empty()
            && peer.io.queued_frames() == 0
            && !self
                .pending
                .as_ref()
                .is_some_and(|p| p.client == peer.client)
        {
            self.close_index(i, CloseCause::Shutdown, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        match self.prepare(i, observe) {
            Ok(true) if self.expire(i, observe) => {
                return Poll::Ready(Ok(Progress::Activity));
            }
            Ok(_) => {}
            Err(error) => {
                let cause = match error {
                    Error::Protocol(e) => CloseCause::Protocol(e),
                    Error::Io(e) => CloseCause::Io(e),
                    other => return Poll::Ready(Err(other)),
                };
                self.close_index(i, cause, observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
        }
        let first = self.peers.get(i).ok_or(Fault::Stale)?.turn;
        for turn in [first, first.other()] {
            let step = match turn {
                Turn::Read => self.read_peer(cx, i, observe),
                Turn::Write => self.write_peer(cx, i, observe),
            };
            if step.is_ready() {
                if let Some(peer) = self.peers.get_mut(i) {
                    peer.turn = turn.other();
                }
                return step;
            }
        }
        Poll::Pending
    }
    fn write_peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        match self.peers.get_mut(i).ok_or(Fault::Stale)?.io.poll_write(cx) {
            Poll::Ready(Err(e)) => {
                self.close_index(i, CloseCause::Io(e), observe);
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(p)) => {
                let peer = self.peers.get_mut(i).ok_or(Fault::Stale)?;
                if p.origin.client != peer.client.serial {
                    return Poll::Ready(Err(Fault::Stale.into()));
                }
                if p.complete {
                    self.report.written = self.report.written.saturating_add(1);
                    observe(Event::Written {
                        client: peer.client.clone(),
                        write: p.origin.write,
                    });
                }
                self.peers.settled_output(i)?;
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn dispatch_input(
        &mut self,
        i: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let wait = match self.process(i, observe) {
            Ok(Input::Consumed) => return Poll::Ready(Ok(Progress::Activity)),
            Ok(Input::Park(wait)) => wait,
            Err(Error::Protocol(e)) => {
                self.close_index(i, CloseCause::Protocol(e), observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        self.peers.park(i, wait)?;
        Poll::Pending
    }

    fn read_peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || self.peers.input_parked(i) {
            return Poll::Pending;
        }
        let ready = self.peers.get(i).is_some_and(|p| p.io.frame().is_some());
        if ready {
            return self.dispatch_input(i, observe);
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
    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.peers.is_empty() {
            return Poll::Pending;
        }
        if let Some((at, slot)) = self.peers.first_deadline()
            && Instant::now() >= at
        {
            self.close_index(slot, CloseCause::Deadline, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let can_retry = self.shutdown.is_none() && self.pending.is_none();
        if can_retry {
            if self
                .peers
                .inventory_blocked_at()
                .is_some_and(|used| self.core.retained_snapshot_bytes() < used)
            {
                self.unblock_inventory();
            }
            if let Some(slot) = self.peers.next_waiter() {
                if self.expire(slot, observe) {
                    return Poll::Ready(Ok(Progress::Activity));
                }
                let result = self.dispatch_input(slot, observe);
                if result.is_ready() {
                    self.peers.schedule(slot);
                    return result;
                }
            }
        }
        let began = self.peers.begin(cx.waker());
        if began {
            while let Some((slot, waker)) = self.peers.next_ready() {
                let result = self.peer(&mut Context::from_waker(&waker), slot, observe);
                if result.is_ready() {
                    self.peers.schedule(slot);
                    return result;
                }
            }
        }
        // Catch releases between the failed attempt and registering the owner.
        // This also covers snapshots held by callers outside the socket owner.
        if can_retry
            && let Some(used) = self.peers.inventory_blocked_at()
            && self.core.poll_snapshot_release(cx, used).is_ready()
        {
            self.peers.inventory_changed();
        }
        // Work scheduled during this turn sits beyond its readiness boundary.
        if began && self.peers.has_ready() || can_retry && self.peers.has_waiter() {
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
            let result = listeners[i].poll_canonical_connection(cx);
            match result {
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
        match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Clock(e))),
            Poll::Ready(Ok(s)) => self.revision = s.revision,
            Poll::Pending => {}
        }
        let sample = self.ports.clock.sample().map_err(Error::Clock)?;
        self.revision = sample.revision;
        if self
            .pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.until)
        {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if self.shutdown == Some(ShutdownMode::Immediate) {
            self.close_all(observe);
        }
        if self.shutdown.is_some() && self.peers.is_empty() && self.pending.is_none() {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if until.is_some_and(|u| Instant::now() >= u) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        for n in 0..3 {
            let class = (self.class + n) % 3;
            let result = match class {
                0 => match self.worker.poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(Some(c))) => {
                        Poll::Ready(self.completion(c, observe).map(|()| Progress::Activity))
                    }
                    Poll::Ready(Ok(None)) if self.pending.is_some() => {
                        Poll::Ready(Err(Fault::OutcomeUnknown.into()))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                    _ => Poll::Pending,
                },
                1 => self.poll_peers(cx, observe),
                _ => self.accept(cx, listeners, observe),
            };
            if result.is_ready() {
                self.class = (class + 1) % 3;
                return result;
            }
        }
        let target = until
            .into_iter()
            .chain(self.pending.as_ref().map(|p| p.until))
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
    /// One bounded cancellation-safe native turn. Clock/storage errors physically
    /// close every original MQ before returning the original error; no clock is
    /// needed by this independent close path.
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
    /// Wait only by polling this same original owner; dropping the future keeps
    /// all RX/TX/cursor/worker/transaction identities and original hard targets.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        mut observe: impl FnMut(Event),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, until, &mut observe)).await
    }
    /// Close actual MQs first, drain the actual original disk result and then
    /// join its sole worker. No secret-bearing response is queued after closure.
    pub async fn shutdown(&mut self, mut observe: impl FnMut(Event)) -> Shutdown {
        self.close_all(&mut observe);
        let mut first = None;
        loop {
            match poll_fn(|cx| self.worker.poll(cx)).await {
                Ok(Some(c)) => {
                    if let Err(e) = self.completion(c, &mut observe)
                        && first.is_none()
                    {
                        first = Some(e);
                    }
                }
                Ok(None) => {
                    if let Some(p) = self.pending.take() {
                        if let Err(cleanup) = self.core.unknown(&p.transaction) {
                            observe(Event::CleanupFailed(cleanup));
                        }
                        if first.is_none() {
                            first = Some(Fault::OutcomeUnknown.into());
                        }
                    }
                    break;
                }
                Err(e) => {
                    if let Some(p) = self.pending.take()
                        && let Err(cleanup) = self.core.unknown(&p.transaction)
                    {
                        observe(Event::CleanupFailed(cleanup));
                    }
                    if first.is_none() {
                        first = Some(e.into());
                    }
                }
            }
        }
        let worker = match poll_fn(|cx| self.worker.poll_join(cx)).await {
            Ok(r) => Some(r),
            Err(e) => {
                if first.is_none() {
                    first = Some(e.into());
                }
                None
            }
        };
        Shutdown {
            report: self.report,
            worker,
            failure: first,
        }
    }
}
impl Drop for Server<'_> {
    fn drop(&mut self) {
        self.close_all(&mut |_| {});
    }
}
