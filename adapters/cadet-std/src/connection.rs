//! Actual caller-driven CORE MQ to pure CADET connection ownership.
//! No discovery, PILS signing, KX/session selection or application coordinator.
mod bindings;
mod types;
use crate::{
    EndpointSource, Error,
    time::{Sample, Timebase},
};
use bindings::{Bindings, SendFrame};
pub use bindings::{PeerSlot, SendSlot};
use gnunet_cadet::connection::{Book, Frame, Neighbor, OutputCapacity, ResetAuthority};
use gnunet_core_client_host::{
    self as core, Client, ConnectionEpoch, Inbound, Message, OwnedTraffic, PayloadState, Peer,
    Progress, SendId, SendOutcome,
};
use gnunet_service_runtime::clock::{ClockSubscription, RuntimeClock};
use gnunet_types::{Error as ProtocolError, MonoInstant};
use gnunet_wire::official::{
    FrameView, HEADER_LEN,
    cadet_peer::PeerMessage,
    core::{Direction, SEND_PREFIX},
};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    ptr,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};
pub use types::{
    Binding, DropReason, Expiration, Limits, MAX_PEER_FRAME, MESSAGE_TYPES, Observer, Report,
    SendBudget, Source, Step,
};
use types::{BudgetPhase, BudgetState};

fn same_message(original: &[u8], returned: &Message) -> bool {
    let returned = returned.as_ref();
    ptr::eq(original, returned) || original == returned
}

/// Actual native CORE driver with bounded per-generation source/send records.
/// The Book stays separately owned so coordinator/session/service layers remain
/// distinct. Only this bridge drives this native client and CORE-neighbor facts.
pub struct Bridge<'core, 'book, 'slots, const C: usize = 64, const S: usize = 32> {
    native: Client<'core, C, S>,
    authority: ResetAuthority<'book>,
    timebase: Timebase,
    bindings: Bindings<'core, 'book, 'slots>,
    epoch: Option<ConnectionEpoch<'core>>,
    local: Option<Peer<'core>>,
    identity_ok: bool,
    fault: Option<ProtocolError>,
    pending_retirement: Option<Progress<'core>>,
    readiness_wake: bool,
    offer: bool,
    offered_frame: Option<Frame<'book>>,
    last_now: MonoInstant,
    limits: Limits,
    report: Report,
    budget_subscription: Option<Box<dyn ClockSubscription>>,
    budget_revision: u64,
    budget_timer: Option<Pin<Box<Sleep>>>,
    cleanup_error: Option<Error>,
    native_failed: bool,
    closed: bool,
}
impl<'core, 'book, 'slots, const C: usize, const S: usize> Bridge<'core, 'book, 'slots, C, S> {
    /// Bind the original Book, empty caller records and one real CORE client.
    /// Provide C peer rows and at least the configured number of send rows.
    /// The Book must have been initialized from this same Timebase's native
    /// sample; its elapsed coordinates are never logical absolute timestamps.
    pub fn new<const P: usize>(
        instance: &'core mut core::Instance,
        source: EndpointSource,
        book: &Book<'book, '_, '_, P>,
        peers: &'slots mut [PeerSlot<'core, 'book>],
        sends: &'slots mut [SendSlot<'core, 'book>],
        limits: Limits,
        timebase: Timebase,
    ) -> Result<Self, Error> {
        let bindings = Bindings::new(peers, sends, C, limits.core.sends)?;
        if limits.send_budget.is_some_and(|budget| {
            budget.lifetime_micros == 0
                || budget.lifetime_micros == u64::MAX
                || budget.retirement_grace_micros == 0
                || budget.retirement_grace_micros == u64::MAX
        }) {
            return Err(ProtocolError::InvalidInput.into());
        }
        let clock = timebase.source();
        if !Arc::ptr_eq(&clock, &source.clock()) {
            return Err(ProtocolError::InvalidInput.into());
        }
        let sample = timebase.sample()?;
        let native = Client::new(
            instance,
            source,
            limits.class_order,
            0,
            &MESSAGE_TYPES,
            limits.core,
        )?;
        // One explicit independently polled budget owner, not a listener/task
        // per send. Default None retains the existing single native listener.
        let budget_subscription = if limits.send_budget.is_some() {
            Some(clock.subscribe()?)
        } else {
            None
        };
        Ok(Self {
            native,
            authority: book.reset_authority(),
            timebase,
            bindings,
            epoch: None,
            local: None,
            identity_ok: false,
            fault: None,
            pending_retirement: None,
            readiness_wake: false,
            offer: true,
            offered_frame: None,
            last_now: sample.monotonic,
            limits,
            report: Report::default(),
            budget_subscription,
            budget_revision: sample.revision,
            budget_timer: None,
            cleanup_error: None,
            native_failed: false,
            closed: false,
        })
    }
    /// Original source clock; cloning creates no independent listener.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.timebase.source()
    }
    /// Shared native elapsed epoch used by this bridge and its original Book.
    /// Cloning never creates a new anchor or changes a live budget's deadline.
    #[must_use]
    pub fn timebase(&self) -> &Timebase {
        &self.timebase
    }
    /// Bounded public counters; no remote delivery is inferred.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Exact current CORE peer to original Neighbor map, for outgoing lookup only.
    #[must_use]
    pub fn neighbor(&self, peer: Peer<'core>) -> Option<Neighbor<'book>> {
        if !self.identity_ok
            || self.pending_retirement.is_some()
            || self.native.peer_request_available(peer).is_err()
        {
            return None;
        }
        self.bindings.peer(peer)?.neighbor()
    }
    fn check<const P: usize>(&self, book: &Book<'book, '_, '_, P>) -> Result<(), Error> {
        if book.reset_authority() != self.authority {
            return Err(ProtocolError::StaleGeneration.into());
        }
        Ok(())
    }
    /// Bounded public operation context from the actual native CORE poll error.
    /// This is an observation of the original driver, not a send/source permit.
    #[must_use]
    pub fn native_failure_context(&self) -> Option<core::OperationContext> {
        self.native_failed
            .then(|| self.native.failure_context())
            .flatten()
    }
    /// Original finite budget target. No new native/Book effect is admitted by
    /// observing it, and canceled waiting futures do not reset its ownership.
    /// This is native elapsed time in timebase(), not a wire absolute deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<MonoInstant> {
        if !self.identity_ok || self.pending_retirement.is_some() {
            return None;
        }
        self.bindings
            .next_budget()
            .map(|(_, budget)| budget.next_deadline())
    }
    /// Independent actual physical cleanup refusal encountered after an original
    /// clock error. Taking it never restores/reconnects that stopped source.
    pub fn take_cleanup_error(&mut self) -> Option<Error> {
        self.cleanup_error.take()
    }
    fn clock_failure(&mut self) {
        // Preserve the original failure while physically fencing wire work.
        // Returned sources subsequently settle on the independent native epoch.
        self.closed = true;
        match self.native.close() {
            Ok(Some(actual)) if self.pending_retirement.is_none() => {
                self.pending_retirement = Some(actual)
            }
            Ok(_) => {}
            Err(error) if self.cleanup_error.is_none() => self.cleanup_error = Some(error),
            Err(_) => {}
        }
        self.identity_ok = false;
        self.budget_timer = None;
    }
    fn time_sample(&mut self) -> Result<Sample, Error> {
        let sample = match self.timebase.sample() {
            Ok(sample) => sample,
            Err(reason) => {
                self.clock_failure();
                return Err(reason.into());
            }
        };
        self.observe_time(sample.monotonic)?;
        Ok(sample)
    }
    fn observe_time(&mut self, now: MonoInstant) -> Result<MonoInstant, Error> {
        if now < self.last_now {
            self.clock_failure();
            return Err(ProtocolError::TimeUncertain.into());
        }
        self.last_now = now;
        Ok(now)
    }
    fn native_time(&mut self) -> Result<MonoInstant, Error> {
        let now = self.timebase.elapsed()?;
        self.observe_time(now)
    }
    fn time(&mut self) -> Result<MonoInstant, Error> {
        Ok(self.time_sample()?.monotonic)
    }
    fn poll_time(&mut self, cx: &mut Context<'_>) -> Poll<Result<MonoInstant, Error>> {
        if self.limits.send_budget.is_none() {
            return Poll::Ready(self.time());
        }
        let observed = self.budget_revision;
        let changed = self
            .budget_subscription
            .as_mut()
            .ok_or(ProtocolError::Closed)?
            .poll_changed(cx, observed);
        match changed {
            Poll::Ready(Err(reason)) => {
                self.clock_failure();
                return Poll::Ready(Err(reason.into()));
            }
            Poll::Ready(Ok(sample)) => self.budget_revision = sample.revision,
            Poll::Pending => {}
        }
        let sample = self.time_sample()?;
        let raced = self
            .budget_subscription
            .as_mut()
            .ok_or(ProtocolError::Closed)?
            .poll_changed(cx, sample.revision);
        match raced {
            Poll::Ready(Err(reason)) => {
                self.clock_failure();
                Poll::Ready(Err(reason.into()))
            }
            Poll::Ready(Ok(changed)) => {
                self.budget_revision = changed.revision;
                cx.waker().wake_by_ref();
                // A legitimate logical adjustment cannot postpone an original
                // native expiry. The sample's elapsed observation remains real;
                // admission samples absolute time independently before send.
                Poll::Ready(Ok(sample.monotonic))
            }
            Poll::Pending => {
                self.budget_revision = sample.revision;
                Poll::Ready(Ok(sample.monotonic))
            }
        }
    }
    fn poll_budget_timer(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        let Some(target) = self.next_deadline() else {
            self.budget_timer = None;
            return Ok(());
        };
        let target = self.timebase.native_bound(target)?;
        let timer = self
            .budget_timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
        if timer.deadline() != target {
            timer.as_mut().reset(target);
        }
        if timer.as_mut().poll(cx).is_ready() {
            // Readiness only wakes this owner; the next coherent sample checks
            // the fixed original native target and actual logical-source state.
            self.budget_timer = None;
            cx.waker().wake_by_ref();
        }
        Ok(())
    }
    fn admit_peer<const P: usize>(
        &mut self,
        peer: Peer<'core>,
        book: &mut Book<'book, '_, '_, P>,
    ) -> Result<Source<'core, 'book>, ProtocolError> {
        let p = self
            .bindings
            .peer(peer)
            .ok_or(ProtocolError::StaleGeneration)?;
        if !self.identity_ok
            || self.pending_retirement.is_some()
            || !p.waiting()
            || self.epoch != Some(peer.epoch())
            || self.native.peer_request_available(peer).is_err()
        {
            return Err(ProtocolError::NotReady);
        }
        let neighbor = match book.neighbor_up(peer.identity().0) {
            // The Book owns the current neighbor until its original send drains.
            Err(ProtocolError::Conflict) => return Err(ProtocolError::WouldBlock),
            result => result?,
        };
        self.bindings.peer_mut(peer)?.attach(neighbor);
        self.refresh_peer(peer, book)?;
        self.offer = true;
        Ok(Source { peer, neighbor })
    }
    /// Retry only already retained actual peer announcements after caller frees
    /// Book resources. No raw identity or synthetic Connected input is accepted.
    pub fn retry_neighbors<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
    ) -> Result<usize, Error> {
        self.check(book)?;
        let now = self.time().inspect_err(|_| self.fence_output(book))?;
        self.refresh_output_capacity(book);
        let mut admitted = 0;
        for index in 0..self.bindings.peer_capacity() {
            if let Some(peer) = self.bindings.waiting_at(index) {
                match self.admit_peer(peer, book) {
                    Ok(source) => {
                        observer.neighbor(source, book, now);
                        admitted += 1;
                    }
                    Err(ProtocolError::Capacity | ProtocolError::WouldBlock) => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(admitted)
    }
    fn fence_output<const P: usize>(&mut self, book: &mut Book<'book, '_, '_, P>) {
        book.observe_output_capacity(OutputCapacity::Blocked);
        self.readiness_wake = false;
    }
    fn refresh_output_capacity<const P: usize>(&mut self, book: &mut Book<'book, '_, '_, P>) {
        if !self.identity_ok
            || self.closed
            || self.pending_retirement.is_some()
            || self.native.request_source_capacity() < HEADER_LEN
        {
            self.fence_output(book);
        } else {
            self.readiness_wake |= book.observe_output_capacity(OutputCapacity::Available);
        }
    }
    fn refresh_peer<const P: usize>(
        &mut self,
        peer: Peer<'core>,
        book: &mut Book<'book, '_, '_, P>,
    ) -> Result<(), ProtocolError> {
        let p = self
            .bindings
            .peer(peer)
            .ok_or(ProtocolError::StaleGeneration)?;
        let Some(neighbor) = p.neighbor().filter(|_| self.identity_ok) else {
            return Ok(());
        };
        let available = if !p.busy() {
            match self.native.peer_request_available(peer) {
                Ok(available) => available,
                // Only actual retirement notices may release a stale neighbor.
                Err(ProtocolError::Stale) => false,
                Err(error) => return Err(error),
            }
        } else {
            false
        };
        let was_ready = book.neighbor_is_ready(neighbor)?;
        book.neighbor_ready(neighbor, available)?;
        self.readiness_wake |= available && !was_ready && book.neighbor_is_ready(neighbor)?;
        Ok(())
    }
    fn retire_peer<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        peer: Peer<'core>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<usize, Error> {
        let p = self
            .bindings
            .peer(peer)
            .ok_or(ProtocolError::StaleGeneration)?;
        if p.busy() {
            return Err(ProtocolError::WouldBlock.into());
        }
        let source = p.source();
        let routes = match source {
            Some(source) => book.neighbor_lost(source.neighbor, now)?,
            None => 0,
        };
        self.bindings.remove_peer(peer)?;
        if let Some(source) = source {
            observer.retired(source, routes, book, now);
        }
        Ok(routes)
    }
    fn book_completion<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Option<Step<'core, 'book>>, Error> {
        let Some(done) = book.completion() else {
            return Ok(None);
        };
        if self.bindings.sends().any(|s| s.frame() == done.frame) {
            return Ok(None);
        }
        observer.completed(done, None, None, book, now);
        self.report.completed = self.report.completed.saturating_add(1);
        book.release_frame(done.frame)?;
        Ok(Some(Step::BookCompleted(done)))
    }
    fn large_send_source<const P: usize>(
        book: &mut Book<'book, '_, '_, P>,
        frame: Frame<'book>,
    ) -> Result<Message, ProtocolError> {
        match book.try_share_frame(frame)? {
            Some(shared) => Message::try_from_shared(shared).map_err(|rejected| rejected.reason),
            None => Message::copy_from(book.frame_bytes(frame)?),
        }
    }
    fn transmit<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        cx: &mut Context<'_>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
    ) -> Result<Option<Step<'core, 'book>>, Error> {
        if !self.identity_ok {
            return Ok(None);
        }
        let Some(queued) = book.next_frame() else {
            return Ok(None);
        };
        let frame = queued.frame;
        let route = queued.route;
        let length = queued.bytes.len();
        let source = self
            .native
            .peer(core::PeerId(queued.neighbor.identity()))
            .and_then(|peer| self.bindings.peer(peer))
            .and_then(|record| record.source())
            .filter(|source| source.neighbor == queued.neighbor)
            .ok_or(ProtocolError::StaleGeneration)?;
        if length > MAX_PEER_FRAME {
            return Ok(Some(Step::SendRefused {
                frame,
                reason: ProtocolError::TooLarge,
                source: Self::large_send_source(book, frame)?,
            }));
        }
        let total = u16::try_from(SEND_PREFIX + length).map_err(|_| ProtocolError::TooLarge)?;
        // One coherent admission sample freezes independent native scheduling
        // targets and the public absolute CORE deadline. A later UTC adjustment
        // can change neither this send's age nor the deadline already on wire.
        let sample = self.time_sample()?;
        let now = sample.monotonic;
        let route_remaining = book
            .create_deadline(frame)?
            .map(|deadline| deadline.0.saturating_sub(now.0));
        if route_remaining == Some(0) {
            let route = route.ok_or(ProtocolError::StaleGeneration)?;
            book.close_route(route)?;
            self.offer = true;
            cx.waker().wake_by_ref();
            return Ok(None);
        }
        let budget = self
            .limits
            .send_budget
            .or_else(|| {
                route_remaining.map(|lifetime_micros| SendBudget {
                    lifetime_micros,
                    ..SendBudget::default()
                })
            })
            .map(|policy| -> Result<_, ProtocolError> {
                let lifetime = route_remaining.map_or(policy.lifetime_micros, |remaining| {
                    remaining.min(policy.lifetime_micros)
                });
                let expires = MonoInstant(
                    now.0
                        .checked_add(lifetime)
                        .filter(|v| *v != u64::MAX)
                        .ok_or(ProtocolError::Overflow)?,
                );
                let hard_stop = MonoInstant(
                    expires
                        .0
                        .checked_add(policy.retirement_grace_micros)
                        .filter(|v| *v != u64::MAX)
                        .ok_or(ProtocolError::Overflow)?,
                );
                self.timebase.native_bound(hard_stop)?;
                let wire_deadline = sample
                    .absolute
                    .as_micros()
                    .checked_add(lifetime)
                    .filter(|value| *value != u64::MAX)
                    .ok_or(ProtocolError::Overflow)?;
                let wire_deadline = if self.limits.send_budget.is_none() {
                    wire_deadline.min(self.limits.send_deadline)
                } else {
                    wire_deadline
                };
                Ok((
                    BudgetState {
                        expires,
                        hard_stop,
                        phase: BudgetPhase::Active,
                    },
                    wire_deadline,
                ))
            })
            .transpose()?;
        let (budget, deadline) = budget
            .map_or((None, self.limits.send_deadline), |(budget, deadline)| {
                (Some(budget), deadline)
            });
        let claim = self.bindings.claim_send(source.peer)?;
        let message = if Message::prefers_shared_output(length) {
            Self::large_send_source(book, frame)?
        } else {
            Message::copy_from(queued.bytes)?
        };
        let send = match self
            .native
            .send(source.peer, self.limits.priority, deadline, message)
        {
            Ok(send) => send,
            Err(rejected) => {
                return Ok(Some(Step::SendRefused {
                    frame,
                    reason: rejected.reason,
                    source: rejected.value,
                }));
            }
        };
        let start = book.start(frame);
        claim.record(
            send,
            start.map_or(
                SendFrame::StartRefused {
                    frame,
                    neighbor: source.neighbor,
                },
                SendFrame::Started,
            ),
            total,
            budget,
        );
        match start {
            Ok(attempt) => {
                // Starting spends the observation that authorized this exact
                // request, which may have taken the last shared slot.
                self.refresh_output_capacity(book);
                let binding = Binding {
                    peer: source.peer,
                    send,
                    attempt,
                };
                observer.started(binding, book, now);
                self.report.started = self.report.started.saturating_add(1);
                Ok(Some(Step::Started(binding)))
            }
            Err(reason) => {
                let (cancelled, cancellation_error) = match self.native.cancel(send) {
                    Ok(cancelled) => (cancelled, None),
                    Err(error) => (None, Some(error)),
                };
                let fenced = book.neighbor_ready(source.neighbor, false);
                self.refresh_output_capacity(book);
                if cancelled.is_some() {
                    self.release_send(send, book, observer, now)?;
                }
                fenced?;
                Ok(Some(Step::StartRefused {
                    send,
                    frame,
                    reason,
                    cancelled,
                    cancellation_error,
                }))
            }
        }
    }
    fn cancelled<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        send: SendId<'core>,
        completion: &core::SendCompletion<Message>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<(), Error> {
        let (original, source) = self.bindings.original(send)?;
        let frame = original.frame();
        if original.written != 0
            || completion.outcome != SendOutcome::CancelledBeforePayload
            || !same_message(book.frame_bytes(frame)?, &completion.source)
        {
            return Err(ProtocolError::Authentication.into());
        }
        if let Some(binding) = original.binding(source) {
            let done = book.settle(binding.attempt, false, now)?;
            // No synthetic private PayloadState: actual synchronous SDK cancel
            // itself proves zero payload. Preserve that distinction to observers.
            observer.completed(done, Some(binding), None, book, now);
            self.report.completed = self.report.completed.saturating_add(1);
            book.release_frame(frame)?;
        }
        self.release_send(send, book, observer, now)
    }
    fn release_send<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        send: SendId<'core>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<(), Error> {
        let (original, source) = self.bindings.original(send)?;
        if !original.detached() {
            self.bindings.release_send(send)?;
            self.refresh_peer(source.peer, book)?;
            return Ok(());
        }
        let routes = book.neighbor_lost(source.neighbor, now)?;
        self.bindings.release_send(send)?;
        observer.retired(source, routes, book, now);
        if self.identity_ok
            && let Some(peer) = self.native.peer(source.peer.identity())
            && self
                .bindings
                .peer(peer)
                .is_some_and(bindings::PeerRecord::waiting)
        {
            match self.admit_peer(peer, book) {
                Ok(source) => observer.neighbor(source, book, now),
                Err(ProtocolError::Capacity | ProtocolError::WouldBlock) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    fn expire<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Option<Step<'core, 'book>>, Error> {
        if !self.identity_ok || self.pending_retirement.is_some() {
            return Ok(None);
        }
        if let Some((send, budget)) = self.bindings.next_budget()
            && now >= budget.next_deadline()
        {
            if budget.phase == BudgetPhase::Draining {
                // Native may already be physically draining an earlier real
                // loss before its receipt reached us. Let that actual receipt
                // drain; never manufacture a second reconnect or Book outcome.
                if matches!(
                    self.native.request_available(
                        self.bindings.original(send)?.1.peer,
                        HEADER_LEN,
                        HEADER_LEN,
                    ),
                    Err(Error::Protocol(ProtocolError::Closed))
                ) {
                    self.identity_ok = false;
                    self.fence_output(book);
                    self.budget_timer = None;
                    return Ok(None);
                }
                let actual = self.native.reconnect()?;
                self.report.forced_reconnects = self.report.forced_reconnects.saturating_add(1);
                self.budget_timer = None;
                return self.progress(actual, book, observer, now).map(Some);
            }
            return self.cancel_for_budget(send, book, observer, now).map(Some);
        }
        while let Some(attempt) = book.take_create_cancellation()? {
            if let Some(send) = self.bindings.cancel_create(attempt)? {
                return self.cancel_for_budget(send, book, observer, now).map(Some);
            }
        }
        Ok(None)
    }
    fn cancel_for_budget<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        send: SendId<'core>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Step<'core, 'book>, Error> {
        let (original, source) = self.bindings.original(send)?;
        let binding = original.binding(source);
        let budget = self.bindings.begin_drain(send)?;
        self.report.expired_sends = self.report.expired_sends.saturating_add(1);
        let cancelled = self.native.cancel(send);
        self.refresh_output_capacity(book);
        let outcome = match cancelled {
            Ok(Some(completion)) => {
                self.cancelled(send, &completion, book, observer, now)
                    .inspect_err(|error| {
                        if let Error::Protocol(reason) = error {
                            self.fault = Some(*reason);
                        }
                    })?;
                Expiration::Cancelled(completion)
            }
            Ok(None) => Expiration::Draining,
            Err(error) => {
                self.report.cancellation_errors = self.report.cancellation_errors.saturating_add(1);
                Expiration::Refused(error)
            }
        };
        self.offer = true;
        Ok(Step::SendExpired {
            binding,
            send,
            expires: budget.expires,
            hard_stop: budget.hard_stop,
            outcome,
        })
    }
    fn expose<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        binding: Binding<'core, 'book>,
        state: PayloadState<'core>,
        written: u16,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<(), Error> {
        let original = self.bindings.send_mut(binding.send)?;
        if original.written == 0 && state.exposed() {
            book.exposed(binding.attempt)?;
            observer.exposed(binding, state, book, now);
            self.report.exposed = self.report.exposed.saturating_add(1);
        }
        original.written = written;
        Ok(())
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Original native tuple/source, independent Book effects and native scheduling time are retained together"
    )]
    fn finish<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        epoch: ConnectionEpoch<'core>,
        peer: Peer<'core>,
        send: SendId<'core>,
        state: PayloadState<'core>,
        completion: core::SendCompletion<Message>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Step<'core, 'book>, Error> {
        let (original, source) = self.bindings.original(send)?;
        let written = original.payload_cursor(source, state)?;
        let frame = original.frame();
        if epoch != source.epoch()
            || peer != source.peer
            || !same_message(book.frame_bytes(frame)?, &completion.source)
        {
            return Err(ProtocolError::Authentication.into());
        }
        if completion.outcome == SendOutcome::Written && !state.complete() {
            return Err(ProtocolError::InvalidInput.into());
        }
        let binding = original.binding(source);
        if let Some(original) = binding {
            self.expose(original, state, written, book, observer, now)?;
            let done = book.settle(original.attempt, state.complete(), now)?;
            observer.completed(done, binding, Some(state), book, now);
            self.report.completed = self.report.completed.saturating_add(1);
            book.release_frame(frame)?;
        } else if state.exposed() {
            return Err(ProtocolError::Conflict.into());
        }
        if state.exposed() && !state.complete() {
            self.report.partial_retirements = self.report.partial_retirements.saturating_add(1);
            if matches!(
                PeerMessage::decode(completion.source.as_ref()),
                Ok(PeerMessage::Encrypted { .. })
            ) {
                self.report.encrypted_partial_retirements =
                    self.report.encrypted_partial_retirements.saturating_add(1);
            }
        }
        self.release_send(send, book, observer, now)?;
        Ok(Step::Finished {
            binding,
            state,
            completion,
        })
    }
    fn dropped(
        &mut self,
        epoch: ConnectionEpoch<'core>,
        peer: core::PeerId,
        connection: Option<Peer<'core>>,
        traffic: OwnedTraffic,
        reason: DropReason,
    ) -> Step<'core, 'book> {
        self.report.dropped = self.report.dropped.saturating_add(1);
        if reason == DropReason::Protocol(ProtocolError::Capacity) {
            self.report.capacity_drops = self.report.capacity_drops.saturating_add(1);
        }
        Step::Dropped {
            epoch,
            peer,
            connection,
            traffic,
            reason,
        }
    }
    fn inbound<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        epoch: ConnectionEpoch<'core>,
        event: Inbound<'core>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Step<'core, 'book>, Error> {
        match event {
            Inbound::Ready { local, .. } => {
                if self.epoch != Some(epoch) || local.identity().0 != self.authority.local() {
                    self.fault = Some(ProtocolError::Authentication);
                    self.identity_ok = false;
                    self.fence_output(book);
                    return Ok(Step::IdentityMismatch {
                        epoch,
                        actual: local,
                        expected: self.authority.local(),
                    });
                }
                self.local = Some(local);
                self.identity_ok = true;
                self.refresh_output_capacity(book);
                Ok(Step::Identity(local))
            }
            Inbound::Connected(peer) => {
                if !self.identity_ok
                    || self.epoch != Some(epoch)
                    || peer.epoch() != epoch
                    || Some(peer) == self.local
                {
                    return Err(ProtocolError::Authentication.into());
                }
                self.bindings.add_peer(peer)?;
                match self.admit_peer(peer, book) {
                    Ok(source) => {
                        observer.neighbor(source, book, now);
                        Ok(Step::Neighbor(source))
                    }
                    Err(reason @ (ProtocolError::Capacity | ProtocolError::WouldBlock)) => {
                        Ok(Step::Waiting {
                            epoch,
                            peer,
                            reason: Some(reason),
                        })
                    }
                    Err(e) => Err(e.into()),
                }
            }
            Inbound::Disconnected(peer) => {
                if peer.epoch() != epoch {
                    return Err(ProtocolError::Authentication.into());
                }
                let record = self
                    .bindings
                    .peer(peer)
                    .ok_or(ProtocolError::StaleGeneration)?;
                if let Some(n) = record.neighbor() {
                    book.neighbor_ready(n, false)?;
                }
                if self.bindings.detach_send(peer)? {
                    Ok(Step::Waiting {
                        epoch,
                        peer,
                        reason: None,
                    })
                } else {
                    let routes = self.retire_peer(peer, book, observer, now)?;
                    Ok(Step::Retired { peer, routes })
                }
            }
            Inbound::SendReady { send, capacity } => {
                let (original, source) = self.bindings.original(send)?;
                Ok(Step::Permit {
                    binding: original.binding(source),
                    capacity,
                })
            }
            Inbound::IgnoredReady { peer, request_id } => {
                // A delayed reply can advance this peer's request frontier
                // after cancellation, even with no outstanding send to finish.
                if let Some(current) = self.native.peer(peer).filter(|current| {
                    current.epoch() == epoch && self.bindings.peer(*current).is_some()
                }) {
                    self.refresh_peer(current, book)?;
                }
                Ok(Step::Core(Progress::Inbound {
                    epoch,
                    event: Inbound::IgnoredReady { peer, request_id },
                }))
            }
            Inbound::Traffic {
                peer,
                connection,
                direction,
                mut traffic,
            } => {
                if self.local.is_some_and(|p| p.identity() == peer) {
                    return Ok(self.dropped(
                        epoch,
                        peer,
                        connection,
                        traffic,
                        DropReason::Loopback,
                    ));
                }
                if !self.identity_ok
                    || self.epoch != Some(epoch)
                    || direction != Direction::Inbound
                    || !matches!(traffic, OwnedTraffic::Full(_))
                {
                    return Ok(self.dropped(
                        epoch,
                        peer,
                        connection,
                        traffic,
                        DropReason::Observation,
                    ));
                }
                let Some(source) = connection
                    .filter(|p| p.epoch() == epoch && p.identity() == peer)
                    .and_then(|p| self.bindings.peer(p))
                    .and_then(|p| p.source())
                else {
                    return Ok(self.dropped(epoch, peer, connection, traffic, DropReason::Source));
                };
                let OwnedTraffic::Full(message) = &mut traffic else {
                    return Err(ProtocolError::InvalidInput.into());
                };
                let input = if Message::prefers_shared_output(message.as_ref().len()) {
                    message.frame_view()
                } else {
                    FrameView::borrowed(message.as_ref())
                };
                let result =
                    book.receive_frame(source.neighbor, input, now, |book, event, wire| {
                        observer.input(source, event, wire, book, now);
                        wire.len()
                    });
                match result {
                    Ok(length) => {
                        self.report.inputs = self.report.inputs.saturating_add(1);
                        Ok(Step::Input {
                            source,
                            bytes: length,
                        })
                    }
                    Err(reason) => {
                        if reason == ProtocolError::Capacity {
                            // This original input is actually consumed below;
                            // never count a local enqueue retry as a dropped packet.
                            if let Ok(message) = PeerMessage::decode(message.as_ref()) {
                                book.discarded_full_buffer(source.neighbor, message);
                            }
                        }
                        Ok(self.dropped(
                            epoch,
                            peer,
                            connection,
                            traffic,
                            DropReason::Protocol(reason),
                        ))
                    }
                }
            }
            other => Ok(Step::Core(Progress::Inbound {
                epoch,
                event: other,
            })),
        }
    }
    fn progress<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        progress: Progress<'core>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        now: MonoInstant,
    ) -> Result<Step<'core, 'book>, Error> {
        match progress {
            Progress::Connected(epoch) => {
                self.epoch = Some(epoch);
                self.local = None;
                self.identity_ok = false;
                Ok(Step::Connected(epoch))
            }
            Progress::Inbound { epoch, event } => self.inbound(epoch, event, book, observer, now),
            Progress::Activity {
                epoch,
                payload: Some(receipt),
                ..
            } => {
                let state = receipt.state();
                if epoch != state.epoch() {
                    return Err(ProtocolError::Authentication.into());
                }
                let (original, source) = self.bindings.original(state.send())?;
                if receipt.previous() != usize::from(original.written) {
                    return Err(ProtocolError::InvalidInput.into());
                }
                let written = original.payload_cursor(source, state)?;
                let binding = original
                    .binding(source)
                    .ok_or(ProtocolError::StaleGeneration)?;
                self.expose(binding, state, written, book, observer, now)?;
                Ok(Step::Writing { binding, receipt })
            }
            Progress::Finished {
                epoch,
                peer,
                send,
                payload,
                completion,
            } => self.finish(epoch, peer, send, payload, completion, book, observer, now),
            Progress::Lost { epoch, cause } => {
                self.identity_ok = false;
                self.fence_output(book);
                for source in self.bindings.sources().filter(|s| s.epoch() == epoch) {
                    book.neighbor_ready(source.neighbor, false)?;
                }
                Ok(Step::Lost { epoch, cause })
            }
            Progress::PeerLost { epoch, peer } => {
                if peer.epoch() == epoch && self.bindings.peer(peer).is_some() {
                    let routes = self.retire_peer(peer, book, observer, now)?;
                    Ok(Step::Retired { peer, routes })
                } else {
                    Ok(Step::Core(Progress::PeerLost { epoch, peer }))
                }
            }
            other => Ok(Step::Core(other)),
        }
    }
    /// Poll one actual native or Book action. Transactional input errors are
    /// explicit packet drops returning original OwnedTraffic, never fake ACKs.
    pub fn poll<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        cx: &mut Context<'_>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        deadline: Option<Instant>,
    ) -> Poll<Result<Step<'core, 'book>, Error>> {
        self.native_failed = false;
        self.check(book)?;
        if !self.identity_ok {
            self.fence_output(book);
        }
        let result = self.poll_step(cx, book, observer, deadline);
        if self.closed || self.fault.is_some() {
            self.fence_output(book);
        }
        // The Node can already have tried to prepare an ACK or DATA while
        // this port was busy. Schedule that work even without a queued frame.
        if std::mem::take(&mut self.readiness_wake) {
            cx.waker().wake_by_ref();
        }
        result
    }
    fn poll_step<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        cx: &mut Context<'_>,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        deadline: Option<Instant>,
    ) -> Poll<Result<Step<'core, 'book>, Error>> {
        if let Some(error) = self.fault {
            return Poll::Ready(Err(error.into()));
        }
        let now = if self.closed || self.pending_retirement.is_some() {
            self.native_time()?
        } else {
            match self.poll_time(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
        };
        if let Some(actual) = self.pending_retirement.take() {
            return Poll::Ready(self.progress(actual, book, observer, now));
        }
        if let Some(step) = self.expire(book, observer, now)? {
            return Poll::Ready(Ok(step));
        }
        self.poll_budget_timer(cx)?;
        if let Some(step) = self.book_completion(book, observer, now)? {
            return Poll::Ready(Ok(step));
        }
        // Higher layers can queue a fresh immutable frame after independent
        // PILS/application progress while CORE itself remains quiet. Retry a
        // newly eligible frame without repeatedly copying the same refused one.
        let queued = book.next_frame().map(|frame| frame.frame);
        if !self.closed && queued.is_some() && (self.offer || queued != self.offered_frame) {
            self.offer = false;
            let submitted = self.transmit(cx, book, observer)?;
            self.offered_frame = book.next_frame().map(|frame| frame.frame);
            if let Some(step) = submitted {
                return Poll::Ready(Ok(step));
            }
        }
        let progress = self.native.poll(cx, deadline);
        // A payload may have been staged even if physical I/O is pending.
        self.refresh_output_capacity(book);
        match progress {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.native_failed = true;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(p)) => {
                self.offer = true;
                let step = self.progress(p, book, observer, now);
                if let Err(Error::Protocol(reason)) = &step {
                    self.fault = Some(*reason);
                }
                Poll::Ready(step)
            }
        }
    }
    /// Wait for one actual action; canceled waits retain all original mappings,
    /// native cursors/sources and Book frames. No background task is spawned.
    pub async fn drive<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
        deadline: Option<Instant>,
    ) -> Result<Step<'core, 'book>, Error> {
        poll_fn(|cx| self.poll(cx, book, observer, deadline)).await
    }
    /// Explicitly retire the actual MQ, preserving original source/result drain.
    pub fn reconnect<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
    ) -> Result<Step<'core, 'book>, Error> {
        self.check(book)?;
        let actual = self.native.reconnect()?;
        self.fence_output(book);
        self.fault = None;
        self.pending_retirement = Some(actual);
        let now = self.native_time()?;
        let actual = self
            .pending_retirement
            .take()
            .ok_or(ProtocolError::StaleGeneration)?;
        self.progress(actual, book, observer, now)
    }
    /// Close actual native work, then keep polling to drain original results and
    /// peer losses. It does not synthesize terminal Book/channel success.
    pub fn close<const P: usize, O: Observer<'core, 'book, P>>(
        &mut self,
        book: &mut Book<'book, '_, '_, P>,
        observer: &mut O,
    ) -> Result<Option<Step<'core, 'book>>, Error> {
        self.check(book)?;
        self.closed = true;
        self.fence_output(book);
        let actual = self.native.close()?;
        self.fault = None;
        if let Some(actual) = actual {
            self.pending_retirement = Some(actual);
        }
        // Physical closure and local settlement use only the original native
        // epoch. They neither repair logical time nor authorize another MQ.
        let now = self.native_time()?;
        self.pending_retirement
            .take()
            .map(|p| self.progress(p, book, observer, now))
            .transpose()
    }
    /// Retry only the real native client's refused source-domain ports.
    pub fn recover_ports(&mut self) -> Result<(), Error> {
        self.native.recover_ports()
    }
}
