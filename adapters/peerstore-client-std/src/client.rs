//! Original logical metadata, immutable source bounds and physical retirement.
use crate::{
    Cancel, Command, EndpointSource, Epoch, Error, Filter, Instance, Kind, Limits, LossCause,
    Operation, Outcome, Progress, Reason, Record, Submission, WriteId,
    ipc::{self, Envelope, Iteration, Monitor, Request},
    scope::Scope,
};
use gnunet_client_host::channel::Channel;
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::Class,
};
use gnunet_types::Error as ProtocolError;
use std::sync::Arc;
mod events;
mod io;
mod operations;
mod start;
use events::{Completion, Events, Loss};
use operations::{Operations, Retention, State, Work};
use start::Start;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Requests,
    Monitor,
}
#[derive(Clone, Copy)]
struct Origin<'a> {
    epoch: Epoch<'a>,
    operation: Operation<'a>,
    write: WriteId<'a>,
    command: Command,
}
struct RequestAlarm {
    target: u64,
    deadline: Deadline,
}
/// One caller-driven bounded MQ. `new` multiplexes STORE/iterators; `new_monitor`
/// reserves a separate explicit MQ because official MONITOR_NEXT has no RID.
/// The client creates no service/backend, background task or implicit Resolver.
pub struct Client<'a> {
    scope: Scope<'a>,
    channel: Channel<Origin<'a>>,
    clock: Arc<dyn RuntimeClock>,
    limits: Limits,
    mode: Mode,
    operations: Operations<'a>,
    source_bytes: usize,
    epoch: Option<Epoch<'a>>,
    events: Events<'a>,
    alarm: Option<Box<RequestAlarm>>,
    read_first: bool,
    yield_due: bool,
    closed: bool,
    clock_fault: Option<ProtocolError>,
    port_blocked: bool,
}

/// An original dedicated monitor scope without a channel or clock subscription.
/// A scope can be reactivated after its preceding client fully drains. Receipt
/// identities remain distinct across activations, even if they outlive a client.
pub struct MonitorSlot<'a>(Scope<'a>);

impl<'a> MonitorSlot<'a> {
    /// Borrow identity storage without creating native resources.
    #[must_use]
    pub fn new(instance: &'a mut Instance) -> Self {
        Self(Scope::new(instance))
    }

    /// Activate the original scope. Refusal leaves it available for another
    /// attempt; success transfers it exclusively to the returned client.
    pub fn open(&mut self, source: EndpointSource, limits: Limits) -> Result<Client<'a>, Error> {
        Client::construct(source, limits, Mode::Monitor, || self.0.take())
    }
}

impl<'a> Client<'a> {
    /// Reserve bounded general STORE/iterator ownership without performing IO.
    pub fn new(
        instance: &'a mut Instance,
        source: EndpointSource,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::construct(source, limits, Mode::Requests, || Ok(Scope::new(instance)))
    }
    /// Reserve one dedicated monitor MQ explicitly. Use a separate Instance from
    /// the general client; there is no implicit per-peer/per-operation thread.
    pub fn new_monitor(
        instance: &'a mut Instance,
        source: EndpointSource,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::construct(source, limits, Mode::Monitor, || Ok(Scope::new(instance)))
    }
    fn construct(
        source: EndpointSource,
        limits: Limits,
        mode: Mode,
        scope: impl FnOnce() -> Result<Scope<'a>, ProtocolError>,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let clock = source.clock();
        let channel = Channel::new(source, limits.framing())?;
        let operations = Operations::new(match mode {
            Mode::Requests => limits.operations,
            Mode::Monitor => 1,
        })?;
        Ok(Self {
            scope: scope()?,
            channel,
            clock,
            limits,
            mode,
            operations,
            source_bytes: 0,
            epoch: None,
            events: Events::default(),
            alarm: None,
            read_first: false,
            yield_due: false,
            closed: false,
            clock_fault: None,
            port_blocked: false,
        })
    }
    fn locate(&self, operation: Operation<'_>) -> Result<(PackedSlot, &State<'a>), ProtocolError> {
        let slot = operation.slot();
        self.operations
            .get(slot)
            .filter(|state| state.operation == operation)
            .map(|state| (slot, state))
            .ok_or(ProtocolError::Stale)
    }
    fn state(&self, slot: PackedSlot) -> Result<&State<'a>, ProtocolError> {
        self.operations.get(slot).ok_or(ProtocolError::Stale)
    }
    fn now(&self) -> Result<u64, ProtocolError> {
        Ok(self.clock.sample()?.now.as_micros())
    }
    fn admit(
        &mut self,
        request: Request<'_>,
        expires: Option<u64>,
    ) -> Result<Operation<'a>, Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if !self.events.is_empty() {
            return Err(ProtocolError::WouldBlock.into());
        }
        let now = self.sample()?;
        if expires.is_some_and(|at| {
            at <= now
                || at
                    .checked_add(self.limits.retirement_grace_micros)
                    .is_none_or(|hard| hard == u64::MAX)
        }) {
            return Err(ProtocolError::Deadline.into());
        }
        if self.operations.is_full() {
            return Err(ProtocolError::Capacity.into());
        }
        let len = request.encoded_len()?;
        let charged = self
            .source_bytes
            .checked_add(len)
            .ok_or(ProtocolError::Capacity)?;
        if len > self.limits.frame_bytes || charged > self.limits.source_bytes {
            return Err(ProtocolError::Capacity.into());
        }
        // A full detach can complete every live operation before returning.
        self.events
            .reserve_admission(self.operations.len() + 1, self.operations.limit())?;
        let scope = &mut self.scope;
        let operation = self.operations.insert(|slot| {
            let (rid, start) = Start::encode(request, len)?;
            Ok(State::new(scope.operation(rid, slot)?, start, expires))
        })?;
        self.source_bytes = charged;
        self.refresh_alarm();
        Ok(operation)
    }
    /// Admit a real official STORE. The optional finite absolute UTC deadline
    /// limits the operation, independently of the record's cache expiry. Only a
    /// matching actual STORE_RESULT produces Outcome::StoreResult; loss never replays it.
    pub fn store(
        &mut self,
        record: Record<'_>,
        options: u32,
        expires: impl Into<Option<u64>>,
    ) -> Result<Operation<'a>, Error> {
        if self.mode != Mode::Requests || record.subsystem.is_none() || record.key.is_none() {
            return Err(ProtocolError::InvalidInput.into());
        }
        self.admit(
            Request::Store(Envelope {
                rid: self.scope.rid()?,
                options,
                reserved: 0,
                record,
            }),
            expires.into(),
        )
    }
    /// Start an original iterator with official implicit credit1. Subsystem is
    /// required; optional peer/key selectors and empty C strings retain their meaning.
    pub fn iterate(
        &mut self,
        filter: Filter<'_>,
        expires: impl Into<Option<u64>>,
    ) -> Result<Operation<'a>, Error> {
        if self.mode != Mode::Requests || filter.subsystem.is_none() {
            return Err(ProtocolError::InvalidInput.into());
        }
        self.admit(
            Request::IterateStart(Iteration {
                rid: self.scope.rid()?,
                filter,
                reserved: 0,
            }),
            expires.into(),
        )
    }
    /// Start this dedicated MQ's one monitor. Initial credit1 is restored only
    /// after each actual MONITOR_START write; a reconnect exposes a new epoch
    /// and fresh SYNC, never uninterrupted live-stream continuity.
    pub fn monitor(
        &mut self,
        filter: Filter<'_>,
        iterate_first: bool,
        expires: impl Into<Option<u64>>,
    ) -> Result<Operation<'a>, Error> {
        if self.mode != Mode::Monitor || filter.subsystem.is_none() || !self.operations.is_empty() {
            return Err(ProtocolError::InvalidInput.into());
        }
        self.admit(
            Request::MonitorStart(Monitor {
                rid: self.scope.rid()?,
                filter,
                iterate_first,
            }),
            expires.into(),
        )
    }
    /// Actually active original physical MQ.
    #[must_use]
    pub const fn epoch(&self) -> Option<Epoch<'a>> {
        self.epoch
    }
    /// Whether this original operation remains logically active, excluding canceled debt.
    #[must_use]
    pub fn live(&self, operation: Operation<'_>) -> bool {
        self.locate(operation).is_ok_and(|(_, state)| state.live())
    }
    /// Remaining record credit from actually fully written starts/grants.
    pub fn credit(&self, operation: Operation<'_>) -> Result<u64, Error> {
        Ok(self.locate(operation)?.1.credit)
    }
    /// Original earliest soft/hard absolute target; a clock listener wakes its owner.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.operations.next_deadline().map(|(target, _)| target)
    }
    /// No logical/debt rows or undelivered original observations remain. This
    /// grants no source/result authority; it permits exclusive compound helpers
    /// to start without swallowing an earlier operation's terminal observation.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.operations.is_empty() && self.events.is_empty()
    }
    /// Original pending logical/debt slots, bounded by Limits.operations.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.operations.len()
    }
    /// Take one already retained actual/local terminal observation without IO.
    pub fn next_event(&mut self) -> Option<Progress<'a>> {
        let next = self.events.pop();
        if self.operations.is_empty() {
            self.events.reclaim_idle();
        }
        next
    }
    fn release_start(&mut self, slot: PackedSlot) {
        if let Ok(released) = self
            .operations
            .change(slot, |state| Ok(state.start.release()))
        {
            self.source_bytes -= released;
        }
    }
    fn remove(&mut self, slot: PackedSlot) {
        let retention = if self.closed {
            Retention::Release
        } else {
            Retention::Reuse
        };
        if let Some(state) = self.operations.remove(slot, retention) {
            self.source_bytes -= state.start.charge();
        }
        self.refresh_alarm();
    }
    fn complete(&mut self, slot: PackedSlot, outcome: Outcome, now: u64) -> Result<(), Error> {
        let grace = self.limits.retirement_grace_micros;
        let completion = self.operations.change(slot, |state| {
            if state.completed() {
                return Ok(None);
            }
            let remove = !state.has_write();
            if !remove {
                state.complete(now, grace);
            }
            Ok(Some((
                remove,
                Completion {
                    epoch: state.epoch(),
                    operation: state.operation,
                    kind: state.kind(),
                    outcome,
                },
            )))
        })?;
        let Some((remove, completion)) = completion else {
            return Ok(());
        };
        self.events.complete(completion);
        if remove {
            self.remove(slot);
        } else {
            self.release_start(slot);
            self.refresh_alarm();
        }
        Ok(())
    }
    fn complete_retired(&mut self, slot: PackedSlot, outcome: Outcome) -> Result<(), Error> {
        let state = self.state(slot)?;
        if !state.completed() {
            let completion = Completion {
                epoch: state.epoch(),
                operation: state.operation,
                kind: state.kind(),
                outcome,
            };
            self.events.complete(completion);
        }
        self.remove(slot);
        Ok(())
    }
    fn sample(&mut self) -> Result<u64, Error> {
        if let Some(error) = self.clock_fault {
            return Err(error.into());
        }
        if self.port_blocked {
            return Err(ProtocolError::Unavailable.into());
        }
        match self.now() {
            Ok(now) => Ok(now),
            Err(error) => {
                let lost = self.refuse_clock(error)?;
                self.events.defer_loss(lost);
                Err(error.into())
            }
        }
    }
    fn refuse_ports(&mut self, error: Error) -> Result<Progress<'a>, Error> {
        self.port_blocked = true;
        self.retire_event(LossCause::Ports(error), false)
    }
    fn refuse_clock(&mut self, error: ProtocolError) -> Result<Loss<'a>, Error> {
        self.clock_fault = Some(error);
        self.retire(LossCause::Clock(error), false)
    }
    fn refresh_alarm(&mut self) {
        if self
            .alarm
            .as_ref()
            .is_some_and(|alarm| Some(alarm.target) != self.next_deadline())
        {
            self.alarm = None;
        }
    }
    fn remove_unwritten(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let operation = self.state(slot)?.operation;
        let count = self.channel.framing_mut().map_or(0, |frame| {
            frame.remove_unwritten(|origin, _| origin.operation == operation, |_, _| {})
        });
        self.operations.change(slot, |state| {
            state.discard_unwritten(count)?;
            Ok(())
        })
    }
    fn retire_operation(
        &mut self,
        slot: PackedSlot,
        reason: Reason,
        now: u64,
    ) -> Result<Cancel, Error> {
        let state = self.state(slot)?;
        if !state.live() {
            return Err(ProtocolError::Stale.into());
        }
        self.remove_unwritten(slot)?;
        let grace = self.limits.retirement_grace_micros;
        let (submission, kind, pending) = self.operations.change(slot, |state| {
            state.retire(reason, now, grace);
            Ok((state.submission(), state.kind(), state.has_write()))
        })?;
        if kind == Kind::Monitor {
            let cause = if reason == Reason::Deadline {
                LossCause::Deadline
            } else {
                LossCause::Requested
            };
            let lost = self.retire(cause, false)?;
            // Retain the actual physical-retirement observation after cancellation.
            self.events.defer_loss(lost);
            return Ok(Cancel::MonitorClosed);
        }
        if submission == Submission::Unsent && !pending {
            self.complete(slot, Outcome::Local { reason, submission }, now)?;
            return Ok(Cancel::Unsent);
        }
        if kind == Kind::Store && !pending {
            self.complete(slot, Outcome::Local { reason, submission }, now)?;
            return Ok(Cancel::Unknown);
        }
        self.refresh_alarm();
        Ok(Cancel::Draining)
    }
    /// Cancel only this exact original operation. A partial frame drains on its
    /// original MQ, ITERATE_STOP remains FIFO, and monitor cancellation physically
    /// closes its dedicated MQ (there is no official MONITOR_STOP message).
    pub fn cancel(&mut self, operation: Operation<'_>) -> Result<Cancel, Error> {
        let (slot, _) = self.locate(operation)?;
        let now = self.sample()?;
        self.retire_operation(slot, Reason::Cancelled, now)
    }
    /// Grant a real next round. Iterators require exhausted current credit and
    /// at most one pending grant; monitors add credit. The service clamps each
    /// increment to256; iteration grants must be nonzero. Monitor zero remains
    /// an official no-op. Credit changes only on actual full local writing.
    pub fn next(&mut self, operation: Operation<'_>, limit: u64) -> Result<(), Error> {
        let (slot, _) = self.locate(operation)?;
        let now = self.sample()?;
        let state = self.state(slot)?;
        if state.live() && state.deadline().is_some_and(|at| now >= at) {
            self.retire_operation(slot, Reason::Deadline, now)?;
            return Err(ProtocolError::Deadline.into());
        }
        if limit == 0 && state.kind() != Kind::Monitor {
            return Err(ProtocolError::InvalidInput.into());
        }
        if !state.live()
            || !state.started()
            || state.has_write()
            || state.kind() == Kind::Store
            || (state.kind() == Kind::Iteration && state.credit != 0)
        {
            return Err(ProtocolError::NotReady.into());
        }
        let limit = limit.min(ipc::MAX_ROUND);
        state
            .credit
            .checked_add(limit)
            .ok_or(ProtocolError::Overflow)?;
        let request = if state.kind() == Kind::Monitor {
            Request::MonitorNext { limit }
        } else {
            Request::IterateNext {
                rid: state.operation.rid(),
                limit,
            }
        };
        self.enqueue(slot, request, Command::Next { limit })
    }
    fn enqueue(
        &mut self,
        slot: PackedSlot,
        request: Request<'_>,
        command: Command,
    ) -> Result<(), Error> {
        let epoch = self.epoch.ok_or(ProtocolError::NotReady)?;
        let state = self.state(slot)?;
        if state.has_write() {
            return Err(ProtocolError::NotReady.into());
        }
        let operation = state.operation;
        let size = request.encoded_len()?;
        let frame = self.channel.framing_mut().ok_or(ProtocolError::NotReady)?;
        frame.reserve(size, Class::Ordinary)?;
        let write = self.scope.write()?;
        frame.send_queue().enqueue_encoded(
            size,
            Origin {
                epoch,
                operation,
                write,
                command,
            },
            Class::Ordinary,
            |bytes| request.encode(bytes),
        )?;
        self.operations.change(slot, |state| {
            state.queue_write(command, epoch);
            Ok(())
        })
    }
    fn prepare(&mut self) -> Result<(), Error> {
        let epoch = self.epoch.ok_or(ProtocolError::NotReady)?;
        let mut next = 0;
        while let Some((slot, work)) = self.operations.next_work(next) {
            next = slot.after();
            if matches!(work, Work::Stop) {
                let rid = self.state(slot)?.operation.rid();
                return match self.enqueue(slot, Request::IterateStop { rid }, Command::Stop) {
                    Ok(()) | Err(Error::Protocol(ProtocolError::WouldBlock)) => Ok(()),
                    Err(error) => Err(error),
                };
            }
            let frame = self.channel.framing_mut().ok_or(ProtocolError::NotReady)?;
            let scope = &mut self.scope;
            let queued = self.operations.change(slot, |state| {
                let bytes = state.start.ready_len()?;
                if !frame.capacity(bytes, Class::Ordinary) {
                    return Ok(false);
                }
                frame.reserve(bytes, Class::Ordinary)?;
                let origin = Origin {
                    epoch,
                    operation: state.operation,
                    write: scope.write()?,
                    command: Command::Start,
                };
                state.start.enqueue(frame.send_queue(), origin)?;
                state.queue_write(Command::Start, epoch);
                Ok(true)
            })?;
            if queued {
                break;
            }
        }
        Ok(())
    }
    fn retire(&mut self, cause: LossCause, retry: bool) -> Result<Loss<'a>, Error> {
        let epoch = self.epoch.take();
        self.channel.detach(); // physical fence always precedes logical result/restoration
        let mut monitor_retained = false;
        let mut next = 0;
        while let Some(slot) = self.operations.first_slot_from(next) {
            next = slot.after();
            let state = self.state(slot)?;
            if state.completed() {
                self.remove(slot);
                continue;
            }
            if state.kind() == Kind::Monitor && state.live() && !self.closed && retry {
                self.operations.change(slot, |state| {
                    state.restore_monitor();
                    Ok(())
                })?;
                monitor_retained = true;
                continue;
            }
            let reason = state.reason().unwrap_or(if self.closed {
                Reason::Closed
            } else {
                Reason::Lost
            });
            let submission = state.submission();
            self.complete_retired(slot, Outcome::Local { reason, submission })?;
        }
        self.alarm = None;
        if retry && !self.closed {
            self.channel.schedule_retry()?;
        }
        Ok(Loss {
            epoch,
            cause,
            monitor_retained,
        })
    }
    fn retire_event(&mut self, cause: LossCause, retry: bool) -> Result<Progress<'a>, Error> {
        self.retire(cause, retry).map(Into::into)
    }
    /// Close the original MQ before any replacement. Stores/iterators terminate
    /// as local Unsent/Unknown; only monitor intent may restore on a new epoch.
    pub fn reconnect(&mut self) -> Result<Progress<'a>, Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        self.retire_event(LossCause::Requested, true)
    }

    /// Release an idle dedicated monitor's physical channel and subscription.
    /// All operations and observations must already have drained. This client
    /// is closed after success; only the returned slot can activate it again.
    pub fn park_monitor(&mut self) -> Result<MonitorSlot<'a>, Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if self.mode != Mode::Monitor {
            return Err(ProtocolError::InvalidInput.into());
        }
        if !self.is_idle() {
            return Err(ProtocolError::WouldBlock.into());
        }
        let scope = self.scope.take()?;
        self.closed = true;
        self.channel.close();
        self.epoch = None;
        self.alarm = None;
        Ok(MonitorSlot(scope))
    }

    /// Permanently close physical owners first. Retained completions remain
    /// available through next_event/drive, with no new key/socket/worker ownership.
    pub fn close(&mut self) -> Result<Option<Progress<'a>>, Error> {
        if self.closed {
            return Ok(None);
        }
        self.closed = true;
        self.channel.close();
        self.retire_event(LossCause::Closed, false).map(Some)
    }
    /// Explicitly recover a refused CLIENT clock/timer/Resolver port. Original
    /// STOREs and iterators are never reconstructed or replayed by this action.
    pub fn recover_ports(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if self.clock_fault.is_none() && !self.port_blocked {
            return Err(ProtocolError::NotReady.into());
        }
        if self.clock_fault.is_some() {
            self.now()?;
        }
        if self.port_blocked {
            self.channel.recover_ports()?;
        }
        self.clock_fault = None;
        self.port_blocked = false;
        Ok(())
    }
}
impl Drop for Client<'_> {
    fn drop(&mut self) {
        let _closed = self.close();
    }
}
