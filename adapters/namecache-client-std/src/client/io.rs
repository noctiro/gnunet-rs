//! Actual original source cursors, addressed responses, and public verification.
use super::{Client, requests::Purpose};
use crate::{AbsoluteTime, Block, Epoch, Error, LocalReason, LossCause, Outcome, Progress, ipc};
use gnunet_client_host::channel::ConnectionStep;
use gnunet_service_runtime::{
    clock::Deadline,
    framing::{ReadStep, ReceiveLayout, ReceiveStorage},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::message_type;
use std::{
    future::{Future, poll_fn},
    task::{Context, Poll},
};
use tokio::time::Instant;

const RECEIVE_STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[ReceiveLayout {
    message_type: message_type::NAMECACHE_LOOKUP_BLOCK_RESPONSE,
    headroom: 0,
}]);

impl<'id> Client<'id> {
    fn dispatch(&mut self, epoch: Epoch<'id>) -> Result<Progress<'id>, Error> {
        let capacity = self.limits.frame_bytes;
        let framed = self.channel.framing_mut().ok_or(Fault::NotReady)?;
        let response = ipc::Response::decode(framed.frame().ok_or(Fault::NotReady)?)?;
        let request_id = response.request_id();
        let Some(row) = self.requests.response_target(request_id) else {
            framed.release_frame();
            return Ok(Progress::Ignored { epoch, request_id });
        };
        let state = self.requests.get(row)?;
        if !state.expects_reply(epoch) {
            return Err(Fault::Malformed.into());
        }
        let outcome = match (state.purpose(), response) {
            (Purpose::Lookup(_), ipc::Response::Lookup { expiration, .. })
                if expiration == AbsoluteTime::UNIX_EPOCH =>
            {
                Outcome::Lookup(None)
            }
            (
                Purpose::Lookup(query),
                ipc::Response::Lookup {
                    expiration, block, ..
                },
            ) => {
                if block.len() > self.limits.block_bytes {
                    return Err(Fault::TooLarge.into());
                }
                let signed = framed
                    .with_frame_input(|mut input| {
                        input.skip_prefix(ipc::BLOCK_PREFIX)?;
                        gnunet_namecache::verify_lookup_input(
                            query, expiration, &mut input, capacity,
                        )
                    })
                    .ok_or(Fault::NotReady)??;
                Outcome::Lookup(signed.map(|signed| Block {
                    signed,
                    query: *query,
                }))
            }
            (Purpose::Cache, ipc::Response::Cache { result, .. }) => Outcome::Cache(result),
            (Purpose::Delete, ipc::Response::Delete { result, .. }) => Outcome::Delete(result),
            _ => return Err(Fault::Malformed.into()),
        };
        framed.release_frame();
        self.requests.change(row, |state| {
            state.finish(outcome);
            Ok(())
        })?;
        Ok(Progress::Completed(self.complete().ok_or(Fault::Conflict)?))
    }
    fn prepare(&mut self, epoch: Epoch<'id>) -> Result<Option<Progress<'id>>, Error> {
        let framed = self.channel.framing_mut().ok_or(Fault::NotReady)?;
        if framed.queued_frames() != 0 {
            return Ok(None);
        }
        let Some(row) = self.requests.next_submit() else {
            return Ok(None);
        };
        let origin = self
            .requests
            .change(row, |state| state.queue(framed, epoch))?;
        Ok(origin.map(|origin| Progress::Queued {
            epoch,
            operation: origin.operation,
            request_id: origin.rid,
        }))
    }
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        epoch: Epoch<'id>,
    ) -> Poll<Result<Progress<'id>, Error>> {
        let progress = match self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_write(cx)
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Ok(self.lost(LossCause::Io(error)))),
            Poll::Ready(Ok(progress)) => progress,
        };
        let origin = progress.origin;
        if origin.epoch != epoch {
            return Poll::Ready(Err(Fault::StaleGeneration.into()));
        }
        let row = self.requests.locate(origin.operation)?;
        self.requests
            .change(row, |state| Ok(state.written(progress)?))?;
        self.read_first = true;
        if progress.complete {
            return Poll::Ready(Ok(Progress::Written {
                epoch,
                operation: origin.operation,
                request_id: origin.rid,
            }));
        }
        Poll::Ready(Ok(Progress::Activity {
            read_bytes: 0,
            written_bytes: progress.bytes,
        }))
    }
    fn read(
        &mut self,
        cx: &mut Context<'_>,
        epoch: Epoch<'id>,
    ) -> Poll<Result<Progress<'id>, Error>> {
        match self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_read(cx)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Ok(self.lost(LossCause::Io(error)))),
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(Ok(self.lost(LossCause::Eof))),
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                self.read_first = false;
                if complete {
                    Poll::Ready(self.dispatch(epoch))
                } else {
                    Poll::Ready(Ok(Progress::Activity {
                        read_bytes: bytes,
                        written_bytes: 0,
                    }))
                }
            }
        }
    }
    // None checks only original native bounds. Canonical source time is used
    // only after the actual shared clock is ready and sampled successfully.
    fn expire(&mut self, now: Option<u64>) -> Result<Option<Progress<'id>>, Error> {
        if self.requests.is_empty() {
            return Ok(None);
        }
        let native = Instant::now();
        if self
            .requests
            .next_drain()
            .is_some_and(|until| native >= until)
        {
            return Ok(Some(self.lost(LossCause::RetirementDeadline)));
        }
        while let Some(row) = self.requests.next_expired(now, native) {
            self.retire_request(row, LocalReason::Deadline)?;
        }
        // Newly created retirement may already be due after a late first poll;
        // it cannot authorize one more native I/O turn.
        if self
            .requests
            .next_drain()
            .is_some_and(|until| Instant::now() >= until)
        {
            return Ok(Some(self.lost(LossCause::RetirementDeadline)));
        }
        Ok(self.complete().map(Progress::Completed))
    }
    /// Earliest original logical deadline. Never renewed by observation waits,
    /// retries or cancellation; native-time bounds independently prevent drift.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.requests.next_logical().map(|(deadline, _)| deadline)
    }
    // Register the existing native target before any canonical-clock wait.
    // This sleep is only a wake source: it never changes hard/retirement bounds.
    fn poll_native_alarm(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Result<(), Fault> {
        let native = self
            .requests
            .next_hard()
            .map(|(at, _)| at)
            .into_iter()
            .chain(self.requests.next_drain())
            .chain(until)
            .min();
        if let Some(target) = native {
            if self.native_at != Some(target) {
                let alarm = self
                    .native_alarm
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
                alarm.as_mut().reset(target);
                self.native_at = Some(target);
            }
            if self
                .native_alarm
                .as_mut()
                .ok_or(Fault::NotReady)?
                .as_mut()
                .poll(cx)
                .is_ready()
            {
                cx.waker().wake_by_ref();
            }
        } else {
            self.native_alarm = None;
            self.native_at = None;
        }
        Ok(())
    }
    fn poll_alarm(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<Result<(), Fault>> {
        self.poll_native_alarm(cx, until)?;
        if let Some(target) = self.next_deadline() {
            if self.alarm_at != Some(target) {
                self.alarm = Some(Box::pin(Deadline::at(
                    self.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(target),
                )?));
                self.alarm_at = Some(target);
            }
            match self
                .alarm
                .as_mut()
                .ok_or(Fault::NotReady)?
                .as_mut()
                .poll(cx)
            {
                Poll::Pending => {}
                Poll::Ready(result) => {
                    self.alarm = None;
                    self.alarm_at = None;
                    result?;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
        } else {
            self.alarm = None;
            self.alarm_at = None;
        }
        Poll::Pending
    }
    fn port_loss(&mut self, error: Error) -> Progress<'id> {
        self.blocked = true;
        self.lost(LossCause::Ports(error))
    }
    fn classified_loss(&mut self, error: Error) -> Progress<'id> {
        let cause = match error {
            Error::Protocol(error)
                if matches!(error, Fault::Capacity | Fault::Overflow | Fault::TooLarge) =>
            {
                LossCause::Resource(error)
            }
            Error::Protocol(error) => LossCause::Protocol(error),
            other => {
                self.blocked = true;
                LossCause::Ports(other)
            }
        };
        self.lost(cause)
    }
    /// Check and arm original native operation/drain deadlines before an outer
    /// owner's canonical-clock wait. Performs no socket IO, logical-clock sample,
    /// decoding or cryptographic verification. Returns at most one actual prior
    /// admission loss, settled completion or native-deadline observation.
    /// Physical source retirement precedes any returned loss; local completion
    /// retains its actual Unsent/Unknown exposure rather than a service result.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Progress<'id>> {
        self.native_guard(cx, None)
    }
    fn native_guard(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Option<Progress<'id>> {
        if let Some((report, cause)) = self.admission_loss.take() {
            return Some(Progress::Lost {
                report,
                cause: LossCause::Ports(cause.into()),
            });
        }
        if let Some(done) = self.complete() {
            return Some(Progress::Completed(done));
        }
        if self.closed || self.blocked || self.paused {
            return None;
        }
        match self.expire(None) {
            Ok(Some(event)) => return Some(event),
            Ok(None) => {}
            Err(error) => return Some(self.classified_loss(error)),
        }
        if let Err(error) = self.poll_native_alarm(cx, until) {
            return Some(self.port_loss(error.into()));
        }
        None
    }
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<Result<Progress<'id>, Error>> {
        if let Some(event) = self.native_guard(cx, until) {
            return Poll::Ready(Ok(event));
        }
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if self.blocked || self.paused {
            if until.is_some_and(|target| Instant::now() >= target) {
                return Poll::Ready(Ok(Progress::WaitDeadline));
            }
            return self
                .channel
                .poll_wait(cx, until)
                .map_ok(|()| Progress::WaitDeadline);
        }
        // A continuously racing clock revision may keep poll_clock pending.
        // Native hard/initial/control/drain bounds must still retire the original
        // source, and their wake must be registered before that independent wait.
        if until.is_some_and(|target| Instant::now() >= target) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        match self.channel.poll_clock(cx) {
            Poll::Pending => {
                return self
                    .channel
                    .poll_wait(cx, until)
                    .map_ok(|()| Progress::WaitDeadline);
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Ok(self.port_loss(error))),
            Poll::Ready(Ok(())) => {}
        }
        let now = match self.clock.sample() {
            Ok(sample) => sample.now.as_micros(),
            Err(error) => return Poll::Ready(Ok(self.port_loss(error.into()))),
        };
        if let Some(event) = self.expire(Some(now))? {
            return Poll::Ready(Ok(event));
        }
        if until.is_some_and(|target| Instant::now() >= target) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if let Poll::Ready(Err(error)) = self.poll_alarm(cx, until) {
            return Poll::Ready(Ok(self.port_loss(error.into())));
        }
        if self.retry {
            self.channel.schedule_retry()?;
            self.retry = false;
        }
        if self.channel.framing().is_none() {
            return match self
                .channel
                .poll_connect_with_receive_storage(cx, RECEIVE_STORAGE)
            {
                Poll::Pending => self
                    .channel
                    .poll_wait(cx, until)
                    .map_ok(|()| Progress::WaitDeadline),
                Poll::Ready(Err(error)) => Poll::Ready(Ok(self.port_loss(error))),
                Poll::Ready(Ok(ConnectionStep::Attached)) => {
                    let epoch = self.scope.epoch()?;
                    self.epoch = Some(epoch);
                    Poll::Ready(Ok(Progress::Connected(epoch)))
                }
                Poll::Ready(Ok(ConnectionStep::Retry { error, retry_after })) => {
                    Poll::Ready(Ok(Progress::ConnectRetry { error, retry_after }))
                }
                Poll::Ready(Ok(ConnectionStep::Unavailable(error))) => {
                    Poll::Ready(Ok(Progress::Unavailable(error)))
                }
            };
        }
        let epoch = self.epoch.ok_or(Fault::StaleGeneration)?;
        if self
            .channel
            .framing()
            .is_some_and(|framed| framed.frame().is_some())
        {
            return Poll::Ready(self.dispatch(epoch));
        }
        if let Some(event) = self.prepare(epoch)? {
            return Poll::Ready(Ok(event));
        }
        if self.read_first {
            if let Poll::Ready(event) = self.read(cx, epoch) {
                return Poll::Ready(event);
            }
            if let Poll::Ready(event) = self.write(cx, epoch) {
                return Poll::Ready(event);
            }
        } else {
            if let Poll::Ready(event) = self.write(cx, epoch) {
                return Poll::Ready(event);
            }
            if let Poll::Ready(event) = self.read(cx, epoch) {
                return Poll::Ready(event);
            }
        }
        self.channel
            .poll_wait(cx, until)
            .map_ok(|()| Progress::WaitDeadline)
    }
    /// Poll one bounded original native step. Canceling the containing future
    /// preserves original partial cursors. The optional wait is observation-only.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<Result<Progress<'id>, Error>> {
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let event = match self.poll_step(cx, until) {
            Poll::Ready(Err(error)) if !self.closed => Poll::Ready(Ok(self.classified_loss(error))),
            other => other,
        };
        if matches!(&event,Poll::Ready(Ok(progress))if !matches!(progress,Progress::Closed|Progress::WaitDeadline))
        {
            self.yield_due = true;
        }
        event
    }
    /// Caller-driven wrapper. No task/thread is started, and cancellation of the
    /// wait does not remove/replace an actual original MQ or request suffix.
    pub async fn drive(&mut self, until: Option<Instant>) -> Result<Progress<'id>, Error> {
        poll_fn(|cx| self.poll(cx, until)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Instance, Limits};
    use gnunet_client_host::EndpointSource;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert outbound capacity is charged and returned without opening a socket"
    )]
    fn shared_cache_keeps_only_backing_allocations_that_fit()
    -> Result<(), Box<dyn std::error::Error>> {
        use gnunet_wire::official::{FrameBuffer, SharedFrame};

        const BLOCK: &[u8] = include_bytes!(
            "../../../../crates/gnunet-gnscrypto/tests/fixtures/edkey_ascii-block.bin"
        );
        let source_bytes = ipc::BLOCK_PREFIX + BLOCK.len() + ipc::QUERY_MESSAGE_LEN;
        let source = EndpointSource::unix("/unused-public-model-socket".into());
        let until = source.clock().sample()?.now.as_micros() + 60_000_000;
        let instance = Instance::new();
        let limits = Limits {
            source_bytes,
            ..Limits::default()
        };
        let mut client = Client::new(&instance, source, limits)?;

        let shared = |extra| {
            SharedFrame::try_new(FrameBuffer::copy_from(BLOCK, extra)?.freeze())
                .map_err(|rejected| rejected.reason)
        };
        let store = client.cache_shared(&shared(16)?, until)?;
        assert!(matches!(
            client.lookup(&[1; ipc::QUERY_LEN], until),
            Err(Error::Protocol(Fault::Capacity))
        ));
        assert_eq!(client.cancel(store)?, crate::Cancellation::Unsent);

        // The oversized backing allocation cannot fit even on an empty queue.
        // Its compact form leaves exactly one query's worth of capacity.
        client.cache_shared(&shared(2 * ipc::QUERY_MESSAGE_LEN)?, until)?;
        client.lookup(&[2; ipc::QUERY_LEN], until)?;
        assert!(matches!(
            client.lookup(&[3; ipc::QUERY_LEN], until),
            Err(Error::Protocol(Fault::Capacity))
        ));
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check original deadlines, exposure and RID after operation slot reuse"
    )]
    fn earlier_deadlines_and_stale_rids_survive_slot_reuse()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{Cancellation, Submission};
        let source = EndpointSource::unix("/unused-public-model-socket".into());
        let base = source.clock().sample()?.now.as_micros();
        let instance = Instance::new();
        let mut client = Client::new(
            &instance,
            source,
            Limits {
                operations: 2,
                source_bytes: 2 * ipc::QUERY_MESSAGE_LEN,
                ..Limits::default()
            },
        )?;
        let later = base + 60_000_000;
        let early = base + 20_000_000;
        let first = client.lookup(&[1; 64], later)?;
        let old = client.lookup(&[2; 64], early)?;
        let rid = client.request_id(old)?;
        assert_eq!(client.next_deadline(), Some(early));
        assert_eq!(client.cancel(old)?, Cancellation::Unsent);
        assert_eq!(client.cancel(old)?, Cancellation::Completed);
        assert!(matches!(
            client.lookup(&[3; 64], early),
            Err(Error::Protocol(Fault::Capacity))
        ));
        let done = client.complete().ok_or(Fault::NotReady)?;
        assert_eq!(done.operation, old);
        assert!(matches!(
            done.outcome,
            Outcome::Local {
                reason: LocalReason::Cancelled,
                submission: Submission::Unsent
            }
        ));

        let next = client.lookup(&[3; 64], early)?;
        assert_eq!(next.slot, old.slot);
        assert_ne!(client.request_id(next)?, rid);
        assert!(client.requests.response_target(rid).is_none());
        assert!(matches!(
            client.cancel(old),
            Err(Error::Protocol(Fault::StaleGeneration))
        ));
        let Some(Progress::Completed(expired)) = client.expire(Some(early))? else {
            return Err(Fault::NotReady.into());
        };
        assert_eq!(expired.operation, next);
        assert!(matches!(
            expired.outcome,
            Outcome::Local {
                reason: LocalReason::Deadline,
                submission: Submission::Unsent
            }
        ));
        assert_eq!(client.pending(), 1);
        assert_eq!(client.next_deadline(), Some(later));
        assert_eq!(client.request_id(first)?, 0);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert the expired partial-cursor state transition; no socket is opened"
    )]
    fn newly_due_retirement_closes_in_first_late_turn() -> Result<(), Box<dyn std::error::Error>> {
        let instance = Instance::new();
        let source = EndpointSource::unix("/unused-public-model-socket".into());
        let now = source.clock().sample()?.now.as_micros();
        let mut client = Client::new(
            &instance,
            source,
            Limits {
                retirement_grace: std::time::Duration::from_secs(1),
                ..Limits::default()
            },
        )?;
        let operation = client.lookup(&[0; 64], now + 1_000_000)?;
        // This pure cursor fixture creates no transport or write receipt.
        let hard = Instant::now()
            .checked_sub(std::time::Duration::from_secs(2))
            .ok_or(Fault::Overflow)?;
        let epoch = client.scope.epoch()?;
        client.requests.change(operation.slot, |state| {
            state.model_partial(epoch, hard);
            Ok(())
        })?;
        assert!(matches!(
            client.expire(None)?,
            Some(Progress::Lost {
                cause: LossCause::RetirementDeadline,
                ..
            })
        ));
        Ok(())
    }

    // A legal revision change between each sample/registration prevents a
    // coherent canonical turn indefinitely. No transport/crypto/key is used.
    #[derive(Clone)]
    struct RacingClock(std::sync::Arc<std::sync::atomic::AtomicU64>);
    impl gnunet_service_runtime::clock::RuntimeClock for RacingClock {
        fn sample(&self) -> Result<gnunet_service_runtime::clock::ClockSample, Fault> {
            Ok(gnunet_service_runtime::clock::ClockSample {
                now: gnunet_types::AbsoluteTime::from_micros(1_000_000),
                revision: self.0.load(std::sync::atomic::Ordering::SeqCst),
            })
        }
        fn subscribe(
            &self,
        ) -> Result<Box<dyn gnunet_service_runtime::clock::ClockSubscription>, Fault> {
            Ok(Box::new(self.clone()))
        }
    }
    impl gnunet_service_runtime::clock::ClockSubscription for RacingClock {
        fn poll_changed(
            &mut self,
            _cx: &mut Context<'_>,
            _observed_revision: u64,
        ) -> Poll<Result<gnunet_service_runtime::clock::ClockSample, Fault>> {
            let revision = self
                .0
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            Poll::Ready(Ok(gnunet_service_runtime::clock::ClockSample {
                now: gnunet_types::AbsoluteTime::from_micros(1_000_000),
                revision,
            }))
        }
    }
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert independent native wake and same-turn expiry in a pure cursor model"
    )]
    fn native_alarm_and_late_retirement_survive_pending_canonical_clock()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let _entered = runtime.enter();
        let revisions = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clock = std::sync::Arc::new(RacingClock(revisions.clone()));
        let source = EndpointSource::unix_with_clock("/unused-public-model-socket".into(), clock);
        let instance = Instance::new();
        let mut client = Client::new(
            &instance,
            source,
            Limits {
                retirement_grace: std::time::Duration::from_secs(1),
                ..Limits::default()
            },
        )?;
        let operation = client.lookup(&[0; 64], 2_000_000)?;
        let hard = Instant::now()
            .checked_add(std::time::Duration::from_secs(60))
            .ok_or(Fault::Overflow)?;
        client.requests.change(operation.slot, |state| {
            state.set_hard(hard);
            Ok(())
        })?;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // poll_clock repeatedly observes a revision race. Its Pending branch
        // must already have registered the original native timer; no connect
        // call or syscall is reached by this model.
        assert!(client.poll_step(&mut cx, None).is_pending());
        assert!(revisions.load(std::sync::atomic::Ordering::SeqCst) > 0);
        assert_eq!(client.native_at, Some(hard));
        assert!(client.native_alarm.is_some());
        let before = revisions.load(std::sync::atomic::Ordering::SeqCst);
        // Model the partial cursor without an actual write receipt.
        // Its original hard+grace is already past at the first later poll.
        let past = Instant::now()
            .checked_sub(std::time::Duration::from_secs(2))
            .ok_or(Fault::Overflow)?;
        let epoch = client.scope.epoch()?;
        client.requests.change(operation.slot, |state| {
            state.model_partial(epoch, past);
            Ok(())
        })?;
        assert!(matches!(
            client.poll_step(&mut cx, None),
            Poll::Ready(Ok(Progress::Lost {
                cause: LossCause::RetirementDeadline,
                report: crate::Loss {
                    operations: 1,
                    exposed: 1,
                    ..
                },
            }))
        ));
        // Native retirement won before any further canonical subscription poll.
        assert_eq!(revisions.load(std::sync::atomic::Ordering::SeqCst), before);
        assert!(client.channel.framing().is_none());
        assert!(matches!(
            client.complete().ok_or(Fault::NotReady)?.outcome,
            Outcome::Local {
                reason: LocalReason::Deadline,
                submission: crate::Submission::Partial { bytes: 1, .. },
            }
        ));
        Ok(())
    }
}
