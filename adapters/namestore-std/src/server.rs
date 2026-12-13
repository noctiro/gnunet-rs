//! Actual official NAMESTORE IPC, original durable effects and bounded streams.
use crate::worker;
use gnunet_namestore::{
    Change, ChangeKind, Code, Core, Decision, Filter, Monitor, Query, Reply, Transaction,
    ZoneIterator,
};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection},
    clock::ClockSubscription,
    framing::{Accounting, Budget, Limits as FrameLimits, ReadStep},
    service::{ActivityBudget, Listener, PeerAddress, ShutdownMode},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::namestore::{CString, Records, Request, Response};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};
mod peers;
mod retirement;
mod streams;
mod types;
pub use crate::Error;
use peers::{OutputProgress, Peers};
use retirement::Retirement;
use streams::{DeliveryProgress, MonitorState};
pub use types::*;
enum Item {
    Business {
        request: u32,
        reply: Reply,
    },
    Lookup {
        request: u32,
        query: Query,
    },
    Reverse {
        request: u32,
        query: Query,
    },
    ReverseMissing {
        request: u32,
        zone: gnunet_namestore::SecretKey,
    },
}
impl Item {
    fn response(&self) -> Result<Response<'_>, Fault> {
        match self {
            Self::Business {
                request,
                reply: Reply::Generic { code },
            } => Ok(Response::Generic {
                rid: *request,
                code: code.value(),
            }),
            Self::Business {
                request,
                reply: Reply::Edit { code, query },
            } => Ok(Response::Edit {
                rid: *request,
                code: u16::try_from(code.value()).map_err(|_| Fault::Overflow)?,
                hint: query.hint().map(CString::new).transpose()?,
                records: query.records()?,
            }),
            Self::Lookup { request, query } => Ok(Response::Lookup {
                rid: *request,
                zone: query.zone().view()?,
                label: CString::new(query.label())?,
                found: i16::from(query.found()),
                reserved: 0,
                records: query.records()?,
            }),
            Self::Reverse { request, query } => Ok(Response::ZoneToName {
                rid: *request,
                code: Code::NONE.value(),
                zone: Some(query.zone().view()?),
                label: Some(CString::new(query.label())?),
                records: query.records()?,
            }),
            // A completed lookup without a match is a normal NO_RESULTS reply.
            // The official C API reads the private-key field before switching
            // on that code, so retain only this request's supplied authority.
            Self::ReverseMissing { request, zone } => Ok(Response::ZoneToName {
                rid: *request,
                code: Code::NO_RESULTS.value(),
                zone: Some(zone.view()?),
                label: None,
                records: Records::empty()?,
            }),
        }
    }
}
struct MutationRequest {
    client: Client,
    rid: u32,
}
impl MutationRequest {
    fn belongs_to(&self, client: &Client) -> bool {
        self.client == *client
    }
}
struct Pending {
    transaction: Transaction,
    job: worker::Job,
    request: Option<MutationRequest>,
    kind: ChangeKind,
    until: Instant,
}
struct MutationResponse {
    request: MutationRequest,
    reply: Reply,
}
struct Notify {
    response: Option<MutationResponse>,
    change: Change,
    until: Instant,
    barrier: bool,
    remaining: usize,
}

#[derive(Clone, Copy)]
enum Turn {
    Worker,
    Notification,
    Retirement,
    Peer,
    Accept,
}
const TURNS: [Turn; 5] = [
    Turn::Worker,
    Turn::Notification,
    Turn::Retirement,
    Turn::Peer,
    Turn::Accept,
];

/// One actual caller-driven SERVICE. One explicit separately started shared
/// snapshot Worker is borrowed; construction starts no task/thread/Resolver.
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
    notify: Option<Notify>,
    retirement: Retirement,
    accept: AcceptState,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    timer: Pin<Box<Sleep>>,
    class: usize,
    listener_cursor: usize,
    report: Report,
    shutdown: Option<ShutdownMode>,
    activities: ActivityBudget,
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
        streams::validate_limits(self.streams)?;
        if self.clients == 0
            || self.clients > 1024
            || self.output_items == 0
            || self.output_items > 4096
            || self.iterators == 0
            || self.iterators > 4096
            || self.output_frames == 0
            || self.output_frames > 64
            || self.output_bytes < self.frame_bytes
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
    /// Retain actual explicit inventory, worker and shared SERVICE ports. This
    /// allocates bounded metadata and one clock subscription; no MQ is opened.
    pub fn new(
        core: Core,
        worker: &'worker mut worker::Worker,
        generation: u64,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let sample = ports.clock.sample().map_err(Error::Clock)?;
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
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
            notify: None,
            retirement: Retirement::default(),
            accept: AcceptState::default(),
            subscription,
            revision: sample.revision,
            timer: Box::pin(tokio::time::sleep(std::time::Duration::ZERO)),
            class: 0,
            listener_cursor: 0,
            report: Report::default(),
            shutdown: None,
            activities: ActivityBudget::default(),
        })
    }
    /// Public counters only; private labels/keys/hints/records are never logged.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Actual ACL/Unix-credential admission precedes private RX/TX allocation.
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
        let serial = self.next_client.checked_add(1).ok_or(Fault::Overflow)?;
        let client = self.peers.attach(connection, &self.limits, |slot| Client {
            domain: self.domain.clone(),
            serial,
            slot,
        })?;
        self.next_client = serial;
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client.clone()));
        Ok(Some(client))
    }
    fn close_index(&mut self, i: PackedSlot, cause: CloseCause, observe: &mut impl FnMut(Event)) {
        if let Some(mut p) = self.peers.remove(i) {
            p.io.retire();
            if p.streams
                .monitor()
                .is_some_and(MonitorState::delivery_pending)
                && let Some(notify) = self.notify.as_mut()
            {
                notify.remaining -= 1;
            }
            for d in p.streams.iter_mut() {
                let request = d.request();
                let debt = d.lost();
                observe(Event::StreamLost {
                    client: p.client.clone(),
                    request,
                    debt,
                });
            }
            p.clear_output();
            self.accept.client_closed();
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed {
                client: p.client,
                cause,
            });
        }
    }
    /// Independently stop this original physical MQ. An admitted mutation
    /// remains bound to its original worker receipt after client loss.
    pub fn close(&mut self, client: &Client, observe: &mut impl FnMut(Event)) -> Result<(), Error> {
        let slot = self.peers.find(client).ok_or(Fault::Stale)?;
        self.close_index(slot, CloseCause::Shutdown, observe);
        Ok(())
    }
    /// Stop original MQs and close storage admission without reading a clock.
    /// Admitted mutations still settle before the writer can be joined.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event)) {
        self.shutdown = Some(ShutdownMode::Immediate);
        self.worker.request_stop();
        while let Some(slot) = self.peers.last_slot() {
            self.close_index(slot, CloseCause::Shutdown, observe);
        }
    }
    /// Begin finite outer shutdown. Existing original output/worker debts remain;
    /// the foreground owns its actual grace and independently forces close.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) {
            self.shutdown = Some(mode);
            self.peers.schedule_all();
        }
    }
    fn deadline(&self, d: std::time::Duration) -> Result<Instant, Fault> {
        Instant::now().checked_add(d).ok_or(Fault::Overflow)
    }
    fn queue(
        &mut self,
        i: PackedSlot,
        item: Item,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let queued = self
            .peers
            .edit_output(i, |p, deadline| p.queue(deadline, item, &self.limits))
            .ok_or(Fault::Stale)??;
        if !queued {
            self.close_index(i, CloseCause::Capacity, observe);
        }
        Ok(queued)
    }
    fn business(
        &mut self,
        i: PackedSlot,
        request: u32,
        reply: Reply,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let code = reply.code();
        let client = self.peers.get(i).map(|p| p.client.clone());
        if self.queue(i, Item::Business { request, reply }, observe)?
            && let Some(client) = client
        {
            observe(Event::Result {
                client,
                request,
                code,
            });
        }
        Ok(())
    }
    fn release(&mut self, i: PackedSlot) -> Result<(), Error> {
        self.peers.release_input(i)?;
        Ok(())
    }
    fn process(
        &mut self,
        i: PackedSlot,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        let mutation_available = self.mutation_available();
        let mut p = self.peers.input(i)?;
        let request = match Request::decode(p.frame) {
            Ok(r) => r,
            Err(Fault::Unsupported) if self.ports.options.tolerant => {
                self.release(i)?;
                return Ok(true);
            }
            Err(e) => return Err(e.into()),
        };
        let owner_blocked = self
            .pending
            .as_ref()
            .and_then(|x| x.request.as_ref())
            .is_some_and(|request| request.belongs_to(p.client))
            || self
                .notify
                .as_ref()
                .and_then(|x| x.response.as_ref())
                .is_some_and(|response| response.request.belongs_to(p.client));
        if owner_blocked
            && !matches!(
                request,
                Request::MonitorNext { .. }
                    | Request::IterateNext { .. }
                    | Request::IterateStop { .. }
            )
        {
            return Ok(false);
        }
        match request {
            Request::Store {
                rid,
                zone,
                sets,
                single_tx,
                ..
            } => {
                if !mutation_available {
                    return Ok(false);
                }
                let d = self.core.store(zone, sets, single_tx == 1, now)?;
                self.mutation(i, rid, d, observe)?;
            }
            Request::Lookup {
                rid,
                zone,
                label,
                filter,
                ..
            } => {
                let q = self
                    .core
                    .lookup(zone, label.bytes(), Filter::from_bits(filter), now)?;
                self.queue(
                    i,
                    Item::Lookup {
                        request: rid,
                        query: q,
                    },
                    observe,
                )?;
            }
            Request::ZoneToName { rid, zone, target } => {
                let item = match self.core.zone_to_name(zone, target)? {
                    Some(query) => Item::Reverse {
                        request: rid,
                        query,
                    },
                    None => Item::ReverseMissing {
                        request: rid,
                        zone: gnunet_namestore::SecretKey::from_serialized(
                            zone.expose_serialized(),
                        )?,
                    },
                };
                self.queue(i, item, observe)?;
            }
            Request::EditBegin {
                rid,
                zone,
                label,
                hint,
                ..
            } => {
                if !mutation_available {
                    return Ok(false);
                }
                let d = self
                    .core
                    .edit_begin(zone, label.bytes(), hint.bytes(), now)?;
                self.mutation(i, rid, d, observe)?;
            }
            Request::EditCancel {
                rid,
                zone,
                label,
                hint,
                replacement,
            } => {
                if !mutation_available {
                    return Ok(false);
                }
                let d = self.core.edit_cancel(
                    zone,
                    label.bytes(),
                    hint.bytes(),
                    replacement.bytes(),
                )?;
                self.mutation(i, rid, d, observe)?;
            }
            Request::IterateStart { rid, zone, filter } => {
                p.start_iterator(rid, || {
                    ZoneIterator::new(
                        &self.core,
                        rid,
                        zone,
                        Filter::from_bits(filter),
                        self.limits.streams,
                    )
                })?;
            }
            Request::IterateNext { rid, limit } => {
                p.iterator(rid)?.grant(limit)?;
            }
            Request::IterateStop { rid } => {
                p.iterator(rid)?.stop();
            }
            Request::MonitorStart {
                zone,
                iterate_first,
                filter,
            } => {
                p.start_monitor(|| {
                    Monitor::new(
                        &self.core,
                        zone,
                        iterate_first == 1,
                        Filter::from_bits(filter),
                        self.limits.streams,
                    )
                })?;
            }
            Request::MonitorNext { limit, .. } => {
                p.monitor()?.grant(limit)?;
            }
        }
        if self.peers.get(i).is_some() {
            self.release(i)?;
        }
        Ok(true)
    }
    fn mutation(
        &mut self,
        i: PackedSlot,
        request: u32,
        decision: Decision,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let transaction = match decision {
            Decision::Immediate(reply) => return self.business(i, request, reply, observe),
            Decision::Prepared(t) => t,
        };
        let client = self.peers.get(i).ok_or(Fault::Stale)?.client.clone();
        self.submit_mutation(
            transaction,
            Some(MutationRequest {
                client,
                rid: request,
            }),
            observe,
        )
    }
    fn mutation_available(&self) -> bool {
        self.pending.is_none() && self.notify.is_none() && self.worker.available()
    }
    fn submit_mutation(
        &mut self,
        transaction: Transaction,
        request: Option<MutationRequest>,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        let client = request.as_ref().map(|request| request.client.clone());
        let stage = self.core.staged().ok_or(Fault::Stale)?;
        let kind = stage.kind;
        let until = match self.deadline(self.limits.storage_lifetime) {
            Ok(u) => u,
            Err(e) => {
                let _abort = self.core.abort(&transaction, Code::UNKNOWN);
                return Err(e.into());
            }
        };
        let job = match self.worker.submit(self.generation, &stage) {
            Ok(j) => j,
            Err(e) => {
                if let Err(cleanup) = self.core.abort(&transaction, Code::UNKNOWN) {
                    observe(Event::CleanupFailed(cleanup));
                }
                return Err(e.into());
            }
        };
        self.pending = Some(Pending {
            transaction,
            job: job.clone(),
            request,
            kind,
            until,
        });
        self.core
            .queued(&self.pending.as_ref().ok_or(Fault::Stale)?.transaction)?;
        self.report.submitted = self.report.submitted.saturating_add(1);
        observe(Event::StorageQueued { client, job, kind });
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
            Ok(generation) => {
                let expected = self.generation.checked_add(1).ok_or(Fault::Overflow)?;
                if generation != expected {
                    if let Err(cleanup) = self.core.unknown(&p.transaction) {
                        observe(Event::CleanupFailed(cleanup));
                    }
                    return Err(Fault::OutcomeUnknown.into());
                }
                self.generation = expected;
                let committed = match self.core.commit(&p.transaction) {
                    Ok(c) => c,
                    Err(e) => {
                        if let Err(cleanup) = self.core.unknown(&p.transaction) {
                            observe(Event::CleanupFailed(cleanup));
                        }
                        return Err(e.into());
                    }
                };
                let response = match (p.request, committed.reply) {
                    (Some(request), Some(reply)) => Some(MutationResponse { request, reply }),
                    (None, None) => None,
                    _ => return Err(Fault::Conflict.into()),
                };
                self.report.committed = self.report.committed.saturating_add(1);
                observe(Event::Committed {
                    job,
                    generation: expected,
                    kind: p.kind,
                });
                if self.shutdown == Some(ShutdownMode::Immediate) {
                    return Ok(());
                }
                let until = self.deadline(self.limits.output_lifetime)?;
                let barrier =
                    committed.change.kind() == ChangeKind::Store && !committed.change.is_empty();
                // Offer while this exact set of monitors owns the pre-commit
                // view. A monitor started later opens on the committed revision.
                let remaining = self.peers.offer_to_monitors(&committed.change, barrier)?;
                if remaining == 0 {
                    return self.finish_mutation(response, observe);
                }
                self.notify = Some(Notify {
                    response,
                    change: committed.change,
                    until,
                    barrier,
                    remaining,
                });
                Ok(())
            }
            Err(failure) => {
                let settled = if failure.commit_unknown() {
                    self.core.unknown(&p.transaction)
                } else {
                    self.core
                        .abort(&p.transaction, Code::BACKEND_FAILED)
                        .map(|_| ())
                };
                if let Err(e) = settled {
                    observe(Event::CleanupFailed(e));
                }
                observe(Event::StorageFailed(failure.clone()));
                Err(Error::Storage(failure))
            }
        }
    }
    fn finish_mutation(
        &mut self,
        response: Option<MutationResponse>,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Error> {
        if let Some(MutationResponse { request, reply }) = response
            && let Some(slot) = self.peers.find(&request.client)
        {
            self.business(slot, request.rid, reply, observe)?;
            self.peers.resume_owner(slot);
        }
        Ok(())
    }
    fn advance_notification(&mut self, i: PackedSlot) -> Result<bool, Error> {
        let Some(n) = self.notify.as_mut() else {
            return Ok(false);
        };
        let Some(monitor) = self.peers.get_mut(i).and_then(|p| p.streams.monitor_mut()) else {
            return Ok(false);
        };
        match monitor.advance_delivery(&n.change, n.barrier)? {
            DeliveryProgress::Idle => return Ok(false),
            DeliveryProgress::Retried => {}
            DeliveryProgress::Settled => n.remaining -= 1,
        }
        Ok(true)
    }
    fn notification(&mut self, observe: &mut impl FnMut(Event)) -> Result<bool, Error> {
        let Some(n) = self.notify.as_ref() else {
            return Ok(false);
        };
        if n.remaining != 0 {
            if Instant::now() < n.until {
                return Ok(false);
            }
            let mut at = 0;
            while let Some((slot, peer)) = self.peers.at(at) {
                if peer
                    .streams
                    .monitor()
                    .is_some_and(MonitorState::delivery_pending)
                {
                    self.close_index(slot, CloseCause::Deadline, observe);
                } else {
                    at += 1;
                }
            }
        }
        let n = self.notify.take().ok_or(Fault::Stale)?;
        self.finish_mutation(n.response, observe)?;
        Ok(true)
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
            Poll::Ready(Ok(actual)) => {
                let completed = self
                    .peers
                    .edit_output(i, |peer, deadline| peer.settle_write(deadline, &actual))
                    .ok_or(Fault::Stale)??;
                if let Some(client) = completed {
                    self.report.written = self.report.written.saturating_add(1);
                    observe(Event::Written {
                        client,
                        write: actual.origin.write,
                    });
                }
                Poll::Ready(Ok(Progress::Activity))
            }
        }
    }
    fn dispatch_input(
        &mut self,
        slot: PackedSlot,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        match self.process(slot, now, observe) {
            Ok(true) => Poll::Ready(Ok(Progress::Activity)),
            Ok(false) => {
                self.peers.wait_for_writer(slot);
                Poll::Pending
            }
            Err(Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                self.peers.retry_input(slot);
                Poll::Pending
            }
            Err(Error::Protocol(error)) => {
                self.close_index(slot, CloseCause::Protocol(error), observe);
                Poll::Ready(Ok(Progress::Activity))
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn read_peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || self.peers.writer_waiting(i) {
            return Poll::Pending;
        }
        if self.peers.get(i).is_some_and(|p| p.io.frame().is_some()) {
            return self.dispatch_input(i, now, observe);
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
    fn peer(
        &mut self,
        cx: &mut Context<'_>,
        i: PackedSlot,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let peer = self.peers.get(i).ok_or(Fault::Stale)?;
        if self.peers.expired(i)
            || self.notify.as_ref().is_some_and(|notification| {
                Instant::now() >= notification.until
                    && peer
                        .streams
                        .monitor()
                        .is_some_and(MonitorState::delivery_pending)
            })
        {
            self.close_index(i, CloseCause::Deadline, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.shutdown.is_some()
            && !peer.has_output()
            && !self
                .pending
                .as_ref()
                .and_then(|pending| pending.request.as_ref())
                .is_some_and(|request| request.belongs_to(&peer.client))
            && !self
                .notify
                .as_ref()
                .and_then(|notification| notification.response.as_ref())
                .is_some_and(|response| response.request.belongs_to(&peer.client))
        {
            self.close_index(i, CloseCause::Shutdown, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let prepared = self
            .peers
            .edit_output(i, |peer, deadline| {
                peer.prepare(deadline, &self.core, &self.limits, now)
            })
            .ok_or(Fault::Stale)?;
        let prepared = match prepared {
            Ok(OutputProgress::Idle) => false,
            Ok(OutputProgress::Advanced) => true,
            Ok(OutputProgress::Queued { client, write }) => {
                observe(Event::Queued { client, write });
                true
            }
            Err(Error::Protocol(e)) => {
                self.close_index(i, CloseCause::Protocol(e), observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
            Err(e) => return Poll::Ready(Err(e)),
        };
        // An invisible batch can free space even when prepare returns Idle.
        if self.advance_notification(i)? || prepared {
            return Poll::Ready(Ok(Progress::Activity));
        }
        let first = self.peers.get(i).ok_or(Fault::Stale)?.read_first;
        for direction in 0..2 {
            let reading = (direction == 0) == first;
            let progress = if reading {
                self.read_peer(cx, i, now, observe)
            } else {
                self.write_peer(cx, i, observe)
            };
            if progress.is_ready() {
                if let Some(p) = self.peers.get_mut(i) {
                    p.read_first = !reading;
                }
                return progress;
            }
        }
        Poll::Pending
    }
    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        let ready = self.peers.begin(cx.waker());
        let can_resume =
            self.shutdown.is_none() && self.peers.has_waiter() && self.mutation_available();
        if can_resume && let Some(slot) = self.peers.next_waiter() {
            if self.peers.expired(slot) {
                self.close_index(slot, CloseCause::Deadline, observe);
                return Poll::Ready(Ok(Progress::Activity));
            }
            let progress = self.dispatch_input(slot, now, observe);
            if progress.is_ready() {
                self.peers.schedule(slot);
                return progress;
            }
        }
        if ready {
            while let Some((slot, waker)) = self.peers.next_ready() {
                let progress = self.peer(&mut Context::from_waker(&waker), slot, now, observe);
                if progress.is_ready() {
                    self.peers.schedule(slot);
                    return progress;
                }
            }
        }
        if can_resume && self.peers.has_waiter() {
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
            drop(self.notify.take());
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if until.is_some_and(|d| Instant::now() >= d) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        let now = sample.now.as_micros();
        for n in 0..TURNS.len() {
            let class = (self.class + n) % TURNS.len();
            let progress = match TURNS[class] {
                Turn::Worker => match self.worker.poll(cx) {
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
                Turn::Notification => match self.notification(observe) {
                    Ok(true) => Poll::Ready(Ok(Progress::Activity)),
                    Ok(false) => Poll::Pending,
                    Err(e) => Poll::Ready(Err(e)),
                },
                Turn::Retirement => match self.retire_withdrawals(now, observe) {
                    Ok(true) => Poll::Ready(Ok(Progress::Activity)),
                    Ok(false) => Poll::Pending,
                    Err(error) => Poll::Ready(Err(error)),
                },
                Turn::Peer => self.poll_peers(cx, now, observe),
                Turn::Accept => self.accept(cx, listeners, observe),
            };
            if progress.is_ready() {
                self.class = (class + 1) % TURNS.len();
                return progress;
            }
        }
        let target = until
            .into_iter()
            .chain(self.peers.next_deadline())
            .chain(self.pending.as_ref().map(|p| p.until))
            .chain(self.notify.as_ref().map(|n| n.until))
            .chain(self.retirement_wake(now))
            .min();
        if let Some(target) = target {
            self.timer.as_mut().reset(target);
            if self.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
    /// Drive one bounded fair native turn. Fatal clock/storage errors physically
    /// stop every original MQ before returning; admitted storage work still drains.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Error>> {
        std::task::ready!(self.activities.poll_turn(cx));
        let result = self.poll_inner(cx, listeners, until, observe);
        match &result {
            Poll::Ready(Err(_)) => self.close_all(observe),
            Poll::Ready(Ok(Progress::Activity)) => {}
            Poll::Ready(Ok(_)) | Poll::Pending => self.activities.reset(),
        }
        result
    }
    /// Caller-driven wrapper preserving original RX/TX/stream/worker cursors on
    /// cancellation. No hidden scheduler task or per-client thread is started.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        mut observe: impl FnMut(Event),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, until, &mut observe)).await
    }
    /// Close original MQs without reading a clock, settle the original
    /// mutation and join the writer. The socket grace does not bound storage
    /// completion.
    pub async fn shutdown(&mut self, mut observe: impl FnMut(Event)) -> Shutdown {
        self.close_all(&mut observe);
        drop(self.notify.take());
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
                        if let Err(e) = self.core.unknown(&p.transaction) {
                            observe(Event::CleanupFailed(e));
                        }
                        if first.is_none() {
                            first = Some(Fault::OutcomeUnknown.into());
                        }
                    }
                    break;
                }
                Err(e) => {
                    if let Some(p) = self.pending.take()
                        && let Err(c) = self.core.unknown(&p.transaction)
                    {
                        observe(Event::CleanupFailed(c));
                    }
                    if first.is_none() {
                        first = Some(e.into());
                    }
                }
            }
        }
        let worker = match poll_fn(|cx| self.worker.poll_join(cx)).await {
            Ok(w) => Some(w),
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

#[cfg(test)]
mod response_tests {
    use super::{Code, Fault, Item, Records, Response};
    use gnunet_namestore::SecretKey;
    use gnunet_wire::official::identity::{KEY_LEN, KeyType};

    #[test]
    fn reverse_miss_is_normal_no_results_with_original_authority() -> Result<(), Fault> {
        for kind in [KeyType::Ecdsa, KeyType::Eddsa] {
            // Synthetic structural source bytes, never a credential or a
            // cryptographic validity claim. No key generation is involved.
            let mut material = [0x42; KEY_LEN];
            material[..4].copy_from_slice(&kind.value().to_be_bytes());
            let item = Item::ReverseMissing {
                request: 0xfedc_ba98,
                zone: SecretKey::from_serialized(&material)?,
            };
            let mut frame = [0; 64];
            let length = item.response()?.encode(&mut frame)?;
            let Response::ZoneToName {
                rid,
                code,
                zone: Some(zone),
                label,
                records,
            } = Response::decode(&frame[..length])?
            else {
                return Err(Fault::Malformed);
            };
            assert_eq!(rid, 0xfedc_ba98);
            assert_eq!(code, 5010);
            assert!(zone.expose_serialized().iter().eq(material.iter()));
            assert!(label.is_none());
            assert_eq!(records.count(), 0);
            assert!(records.bytes().is_empty());
        }
        Ok(())
    }

    #[test]
    fn reverse_failure_words_remain_raw_failures() -> Result<(), Fault> {
        // Only the completed no-match Item changes. Actual producer failures,
        // including a reference peer's 5002, stay distinct and unnormalized.
        for raw in [
            Code::ZONE_NOT_FOUND.value(),
            Code::UNKNOWN.value(),
            Code::BACKEND_FAILED.value(),
            u32::MAX,
        ] {
            let response = Response::ZoneToName {
                rid: 17,
                code: raw,
                zone: None,
                label: None,
                records: Records::empty()?,
            };
            let mut frame = [0; 64];
            let length = response.encode(&mut frame)?;
            let Response::ZoneToName { rid, code, .. } = Response::decode(&frame[..length])? else {
                return Err(Fault::Malformed);
            };
            assert_eq!(rid, 17);
            assert_eq!(code, raw);
            assert_ne!(code, Code::NO_RESULTS.value());
            assert_ne!(code, Code::NONE.value());
        }
        Ok(())
    }
}
