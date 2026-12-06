//! Multi-query ownership and failure isolation around the existing resolver.
use crate::expiry_checkpoint::{
    Checkpoint, Eligibility, ExpiryCheckpointError, Location, Recovery, WakeCutoff,
};
use crate::ports::{
    Bounds, Close, NativeFailure, Operation, Provider, RefreshProvider, Shared, Value,
};
use crate::refresh;
use gnunet_gns::{EffectId, Failure, Lookup, QueryId, Record, Resolver};
use gnunet_types::{AbsoluteTime, Error};
use std::{
    future::Future,
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

mod queries;
mod task;
#[cfg(test)]
mod tests;

use queries::{CheckpointWait, Completion, GuardFailure, Resume};
use task::{GuardFault, Kind, StartError, Tasks};

type Op<P> = <P as Provider>::Operation;
type NativeError<P> = <Op<P> as Operation>::Error;
type NativeReport<P> = <Op<P> as Operation>::Report;
/// An observation with this provider's concrete error and retirement report.
pub type ProviderEvent<'a, P> = Event<'a, NativeError<P>, NativeReport<P>>;

/// A distinct native or local receipt failure. Native payloads stay owned.
#[derive(Debug)]
pub enum Cause<E> {
    /// Actual native/source error.
    Native(E),
    /// Wrong receipt kind, bounded-resource rejection or pure processing error.
    Protocol(Error),
    /// Actual NAMECACHE status, which is not an acknowledgement of success.
    CacheStore(i32),
}
/// An event releases its actual cause/report to the caller exactly once. The
/// caller must preserve those facts alongside the final result, including a
/// successful lookup whose optional cache insertion or retirement failed.
#[derive(Debug)]
pub enum Event<'a, E, R> {
    /// One original native operation was admitted, not completed.
    Started {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
    },
    /// One correctly typed actual observation was consumed by the resolver.
    Observed {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
    },
    /// A callback really arrived after the original bound. Preserve its facts
    /// without granting it authority to finish the logical lookup.
    LateObservation {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Actual late observation with its owned native result.
        value: Result<Value, E>,
    },
    /// A constructor refused after the original bound; retain both timeout
    /// semantics and the actual refusal. No replacement attempt is admitted.
    LateRefusal {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Original typed native error.
        error: E,
    },
    /// A bad candidate did not exhaust or restart its original DHT GET.
    Ignored {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Original protocol or validation reason.
        reason: Error,
    },
    /// Only this exact effect failed. The optional second error is a distinct
    /// pure receipt failure; neither cause is replaced by a diagnostic string.
    Failed {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Actual failure category and owned original error.
        cause: Cause<E>,
        /// Independent failure while delivering this effect receipt.
        receipt_error: Option<Error>,
    },
    /// Native-only guard failed before any canonical time read. Its reason is
    /// retained for the exact effect's later clock-dependent failure receipt.
    GuardFailed {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Original typed native error.
        error: E,
    },
    /// This original request's fixed native/logical bound elapsed. Actual
    /// operation retirement remains owned; this is not its Closed report.
    Expired {
        /// Original logical query.
        query: QueryId<'a>,
    },
    /// Actual progress of this original operation's retained close work.
    Retiring {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
    },
    /// A distinct error from original cancellation/retirement, still not Closed.
    RetireFailed {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Original typed native error.
        error: E,
    },
    /// Original native operation actually relinquished its work.
    Retired {
        /// Original logical query.
        query: QueryId<'a>,
        /// Exact original dependency effect.
        effect: EffectId<'a>,
        /// Actual retirement report from the original native operation.
        report: R,
    },
    /// An owned query result is now available, and its operation has retired.
    /// A service must still encode/write it on the original client connection.
    Ready {
        /// Original logical query.
        query: QueryId<'a>,
    },
    /// Actual independent cache-refresh observation. It carries no foreground
    /// query/effect identity and cannot complete or cancel a caller lookup.
    Refresh(refresh::Event<E, R>),
    /// The private expiry checkpoint failed; this writer accepts no further cuts.
    ExpiryCheckpointFailed(ExpiryCheckpointError),
    /// Actual process/shared-source observation, independent of other queries.
    Shared(Shared<E>),
    /// All native operations and provider shared resources actually retired.
    /// Untaken logical results may remain for the caller to consume.
    Stopped,
}
/// Bounded business manager. It creates no listener, dependency source, broker,
/// key or detached task. The future SERVICE owns the same SharedClock
/// and calls poll_native_guard before reading it, then poll with that sample.
///
/// Native failures are per operation. A shared-source failure is an event and
/// never clears unrelated requests. A later source recovery does not recreate
/// an old query, renew its Bounds, or replay an exposed CachePut.
/// One native alarm follows the earliest unfinished query's hard deadline.
pub struct Manager<'a, P: RefreshProvider> {
    resolver: Resolver<'a>,
    provider: P,
    queries: queries::Table<'a>,
    tasks: Tasks<'a, Op<P>>,
    alarm: Option<Pin<Box<Sleep>>>,
    phase: usize,
    closing: bool,
    stopped: bool,
    shared_close_error: Option<NativeError<P>>,
    refresh: refresh::Pool<P::RefreshOperation>,
    checkpoint: Option<Checkpoint>,
}
impl<'a, P: RefreshProvider> Manager<'a, P> {
    /// Configure a bounded query/operation table; starts no native work.
    pub fn new(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        limits: gnunet_gns::Limits,
    ) -> Result<Self, Error> {
        Self::new_with_refresh(instance, provider, limits, refresh::Limits::default())
    }
    /// Construct explicit independently bounded near-expiry cache refresh work.
    /// Zero jobs disables even the pure optional hint allocation.
    pub fn new_with_refresh(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        limits: gnunet_gns::Limits,
        refresh_limits: refresh::Limits,
    ) -> Result<Self, Error> {
        let resolver = Resolver::new(instance, limits)?;
        Self::from_resolver(resolver, provider, limits, refresh_limits, None)
    }

    /// Restore and retain this manager's private expiry history before admission.
    ///
    /// The absolute directory must have an existing durable parent.
    /// The checkpoint worker coalesces updates independently of network queries.
    /// Orderly shutdown drains the final cut and joins the worker.
    pub fn new_with_expiry_checkpoint(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        limits: gnunet_gns::Limits,
        refresh_limits: refresh::Limits,
        directory: &Path,
    ) -> Result<Self, ExpiryCheckpointError> {
        Self::with_checkpoint(
            instance,
            provider,
            limits,
            refresh_limits,
            Location::Direct(directory),
        )
    }

    /// Restore expiry history below a managed namespace root.
    ///
    /// Missing directories below `root` are created privately. When the
    /// root's parent qualifies as a namespace, the root can also be created
    /// and its directory name is synchronized even after an interrupted start.
    pub fn new_with_managed_expiry_checkpoint(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        limits: gnunet_gns::Limits,
        refresh_limits: refresh::Limits,
        root: &Path,
        directory: &Path,
    ) -> Result<Self, ExpiryCheckpointError> {
        Self::with_checkpoint(
            instance,
            provider,
            limits,
            refresh_limits,
            Location::Managed { root, directory },
        )
    }

    fn with_checkpoint(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        limits: gnunet_gns::Limits,
        refresh_limits: refresh::Limits,
        location: Location<&Path>,
    ) -> Result<Self, ExpiryCheckpointError> {
        Self::with_checkpoint_recovery(
            instance,
            provider,
            refresh_limits,
            Recovery::prepare(limits, location)?,
        )
    }

    pub(crate) fn with_checkpoint_recovery(
        instance: &'a mut gnunet_gns::Instance,
        provider: P,
        refresh_limits: refresh::Limits,
        recovery: Recovery,
    ) -> Result<Self, ExpiryCheckpointError> {
        let limits = recovery.limits();
        let (resolver, checkpoint) = recovery.restore(instance)?;
        Ok(Self::from_resolver(
            resolver,
            provider,
            limits,
            refresh_limits,
            Some(checkpoint),
        )?)
    }

    fn from_resolver(
        mut resolver: Resolver<'a>,
        provider: P,
        limits: gnunet_gns::Limits,
        mut refresh_limits: refresh::Limits,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self, Error> {
        if !limits.cache {
            refresh_limits.jobs = 0;
        }
        let _capacity = limits
            .queries
            .checked_add(refresh_limits.jobs)
            .ok_or(Error::Overflow)?;
        let refresh = refresh::Pool::new(refresh_limits)?;
        resolver.enable_cache_refresh(refresh.enabled());
        Ok(Self {
            resolver,
            provider,
            queries: queries::Table::new(limits.queries)?,
            tasks: Tasks::new(limits.queries)?,
            alarm: None,
            phase: 0,
            closing: false,
            stopped: false,
            shared_close_error: None,
            refresh,
            checkpoint,
        })
    }
    /// Admit one original explicit-zone request. No native provider work starts
    /// until poll; the same Bounds is passed to all later dependency attempts.
    pub fn lookup(
        &mut self,
        request: Lookup<'_>,
        bounds: Bounds,
        now: AbsoluteTime,
    ) -> Result<QueryId<'a>, Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        if bounds.expired(now) {
            return Err(Error::Timeout);
        }
        let query = self.resolver.lookup(request)?;
        let admission = self.queries.reserve(query).and_then(|()| {
            if bounds.expired(now) {
                Err(Error::Timeout)
            } else {
                Ok(())
            }
        });
        if let Err(error) = admission {
            if !self.resolver.is_finished(query)? {
                self.resolver.cancel(query)?;
            }
            let _retired = self.resolver.take_result(query)?.ok_or(Error::NotReady)?;
            return Err(error);
        }
        self.queries.insert_reserved(query, bounds);
        Ok(query)
    }
    /// Original requests, including untaken results and retiring operations.
    pub fn queries(&self) -> usize {
        self.queries.len()
    }
    /// The IPC frontend and interception share the same original query slots.
    pub(crate) fn accepts_query(&self) -> bool {
        !self.closing && !self.queries.is_full()
    }
    /// Actual operation owners, including all cancellation/close debt.
    pub fn operations(&self) -> usize {
        self.tasks.len() + self.refresh.operations()
    }
    /// Actual bounded background observations, independent of caller results.
    pub fn refresh_stats(&self) -> refresh::Stats {
        self.refresh.stats()
    }
    /// Earliest original canonical bound. Native alarms remain independent.
    pub fn next_wakeup(&self) -> Option<AbsoluteTime> {
        self.queries
            .next_canonical()
            .map(|(_, at)| at)
            .into_iter()
            .chain(self.refresh.next_until())
            .min()
    }
    /// Earliest original native query bound; provider native guards additionally
    /// cover their source/partial-frame/cancellation deadlines.
    pub fn next_native_deadline(&self) -> Option<Instant> {
        self.queries
            .next_native()
            .map(|(_, at)| at)
            .into_iter()
            .chain(self.refresh.next_hard())
            .min()
    }
    /// Read-only provider state, including its actual source recovery state.
    pub fn provider(&self) -> &P {
        &self.provider
    }
    /// Explicit provider recovery/control. The caller must obey the same
    /// original-owner/source contracts; this does not renew any query budget.
    pub fn provider_mut(&mut self) -> &mut P {
        &mut self.provider
    }
    /// True only after stop and actual retirement, never merely timeout/Drop.
    pub fn is_quiescent(&self) -> bool {
        self.closing
            && self.operations() == 0
            && self.refresh.is_empty()
            && self.provider.is_closed()
            && self.checkpoint.as_ref().is_none_or(Checkpoint::stopped)
    }
    /// Cancel only the exact original query, clock-free. Its original operation
    /// remains until poll_close reports actual Closed. Foreign/stale IDs fail.
    pub fn cancel(&mut self, query: QueryId<'_>) -> Result<(), Error> {
        self.finish(self.queries.get(query)?.query, Failure::Cancelled)
    }
    /// Stop new admissions once. Every original operation is fenced/retired;
    /// all native causes remain in per-operation or shared events. No new grace
    /// period, source time, epoch or replacement provider is constructed here.
    pub fn begin_close(&mut self) -> Result<(), Error> {
        if self.closing {
            return Ok(());
        }
        self.closing = true;
        self.alarm = None;
        self.resolver.enable_cache_refresh(false);
        self.refresh.begin_close();
        let mut first = None;
        for i in 0..self.queries.extent() {
            if let Some(query) = self.queries.query_at(i)
                && let Err(error) = self.finish(query, Failure::Cancelled)
            {
                first.get_or_insert(error);
            }
        }
        self.shared_close_error = self.provider.begin_close();
        first.map_or(Ok(()), Err)
    }
    /// Consume the actual result only after its original native task retired.
    /// Query capacity is released here, not on admission/write or a timer.
    pub fn take_result(
        &mut self,
        query: QueryId<'_>,
    ) -> Result<Option<Result<Vec<Record>, Failure>>, Error> {
        let row = self.queries.get(query)?;
        let Some(completion) = row.completion() else {
            return Ok(None);
        };
        let query = row.query;
        let result = self.resolver.take_result(query)?.ok_or(Error::NotReady)?;
        self.queries.remove_completed(query);
        Ok(Some(match completion {
            Completion::Resolved => result,
            Completion::Failed(failure) => Err(failure),
        }))
    }

    fn retire(&mut self, query: QueryId<'a>) -> Result<(), Error> {
        if let Some(slot) = self.queries.get(query)?.task() {
            self.tasks.begin_close(slot, query)?;
        }
        Ok(())
    }

    fn collect(&mut self, query: QueryId<'a>) -> Result<(), Error> {
        if !self.queries.get(query)?.is_resolved() && self.resolver.is_finished(query)? {
            let dependency = self.resolver.expiry_dependency(query)?;
            match self.expiry_eligibility(dependency) {
                Eligibility::Committed => self.queries.complete(query, Completion::Resolved)?,
                Eligibility::Pending => self.queries.await_checkpoint(
                    query,
                    CheckpointWait {
                        revision: dependency,
                        resume: Resume::Result,
                    },
                )?,
                Eligibility::Failed => self
                    .queries
                    .complete(query, Completion::Failed(Failure::Fault(Error::Storage)))?,
            }
            self.retire(query)?;
        }
        Ok(())
    }

    fn expiry_eligibility(&self, revision: u64) -> Eligibility {
        Eligibility::of(self.checkpoint.as_ref(), revision)
    }

    fn finish(&mut self, query: QueryId<'a>, failure: Failure) -> Result<(), Error> {
        if !self.queries.get(query)?.is_complete() {
            let completion = if self.resolver.is_finished(query)? {
                let waiting = self.queries.get(query)?.checkpoint().is_some();
                let revision = self.resolver.expiry_dependency(query)?;
                if !waiting && matches!(self.expiry_eligibility(revision), Eligibility::Committed) {
                    Completion::Resolved
                } else {
                    Completion::Failed(failure)
                }
            } else {
                self.resolver.cancel(query)?;
                Completion::Failed(failure)
            };
            self.queries.complete(query, completion)?;
        }
        self.retire(query)
    }

    fn expire(&mut self, query: QueryId<'a>) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        self.finish(query, Failure::Fault(Error::Timeout))?;
        Ok(Some(Event::Expired { query }))
    }

    fn poll_alarm(&mut self, cx: &mut Context<'_>, hard: Instant) -> bool {
        if Instant::now() >= hard {
            return true;
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(hard)));
        if alarm.deadline() != hard {
            alarm.as_mut().reset(hard);
        }
        alarm.as_mut().poll(cx).is_ready()
    }

    fn fail_effect(
        &mut self,
        query: QueryId<'a>,
        effect: EffectId<'a>,
        reason: Error,
        spent: u32,
        now: AbsoluteTime,
    ) -> Option<Error> {
        let result = self
            .resolver
            .failed_counted(effect, reason, spent, now.as_micros());
        let mut secondary = result.err();
        if let Err(error) = self.collect(query) {
            secondary.get_or_insert(error);
        }
        // An unsuccessful receipt may leave the pure effect pending. Fence that
        // request explicitly instead of dropping the native task and silently
        // admitting the same action again on a replacement source.
        let retirement = if secondary.is_some() {
            self.finish(query, Failure::Fault(reason))
        } else {
            self.retire(query)
        };
        if let Err(error) = retirement {
            secondary.get_or_insert(error);
        }
        self.queries.retry_preparation(query);
        secondary
    }
    /// Native-only first phase, also usable when the canonical clock is lost.
    /// Checks original request deadlines and ready native source guards;
    /// never admits a new effect or processes records with a guessed timestamp.
    pub fn poll_native_guard(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        if let Some(error) = self.shared_close_error.take() {
            return Ok(Some(Event::Shared(Shared::Failed(error))));
        }
        let next = self.queries.next_native();
        if !self.tasks.is_empty()
            && let Some((query, hard)) = next
            && Instant::now() >= hard
        {
            return self.expire(query);
        }
        if let Some(GuardFault {
            slot,
            query,
            effect,
            was_running,
            error,
        }) = self.tasks.poll_guards(cx.waker())?
        {
            debug_assert_eq!(self.queries.get(query)?.task(), Some(slot));
            if was_running {
                self.queries.defer_guard_failure(
                    query,
                    GuardFailure {
                        effect,
                        reason: error.reason(),
                        spent: error.spent(),
                    },
                )?;
            }
            return Ok(Some(Event::GuardFailed {
                query,
                effect,
                error,
            }));
        }
        if let Some((query, hard)) = next {
            if self.poll_alarm(cx, hard) {
                return self.expire(query);
            }
        } else {
            self.alarm = None;
        }
        if !self.closing
            && let Some(intent) = self.resolver.take_cache_refresh()
            && let Some(event) = self.refresh.admit(intent)
        {
            return Ok(Some(Event::Refresh(event)));
        }
        if let Some(event) = self.refresh.guard(cx) {
            return Ok(Some(Event::Refresh(event)));
        }
        if let Some(error) = self.provider.poll_native_guard(cx) {
            return Ok(Some(Event::Shared(Shared::Failed(error))));
        }
        if let Some(checkpoint) = &mut self.checkpoint {
            let before = WakeCutoff::of(Some(checkpoint));
            let result = checkpoint.poll(cx, &mut self.resolver, self.closing);
            let ready = WakeCutoff::of(Some(checkpoint));
            if before != ready {
                self.queries.schedule_checkpoint_waiters(ready);
                self.refresh.checkpoint_progress(ready);
            }
            if let Err(error) = result {
                return Ok(Some(Event::ExpiryCheckpointFailed(error)));
            }
        }
        Ok(None)
    }
    fn retirement(&mut self) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        while let Some((slot, task)) = self.tasks.next_retirement() {
            let query = task.query;
            let effect = task.effect;
            let event = match task.poll_close() {
                Poll::Pending => continue,
                Poll::Ready(Close::Activity) => {
                    self.tasks.schedule_guard(slot);
                    Event::Retiring { query, effect }
                }
                Poll::Ready(Close::Failed(error)) => {
                    self.tasks.schedule_guard(slot);
                    Event::RetireFailed {
                        query,
                        effect,
                        error,
                    }
                }
                Poll::Ready(Close::Closed(report)) => {
                    self.queries
                        .retired(query, slot, WakeCutoff::of(self.checkpoint.as_ref()))?;
                    self.tasks.remove_retired(slot)?;
                    Event::Retired {
                        query,
                        effect,
                        report,
                    }
                }
            };
            return Ok(Some(event));
        }
        Ok(None)
    }
    /// Continue original cleanup during clock failure/Stop. This method starts
    /// no ordinary provider effect and requires no canonical-clock sample.
    pub fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ProviderEvent<'a, P>, Error>> {
        if let Some(event) = self.poll_native_guard(cx)? {
            return Poll::Ready(Ok(event));
        }
        if let Some(event) = self.retirement()? {
            return Poll::Ready(Ok(event));
        }
        if let Some(event) = self.refresh.poll_close() {
            return Poll::Ready(Ok(Event::Refresh(event)));
        }
        if let Poll::Ready(event) = self.provider.poll_shared(cx) {
            return Poll::Ready(Ok(Event::Shared(event)));
        }
        self.park()
    }
    fn receive(&mut self, now: AbsoluteTime) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        while let Some((slot, task)) = self.tasks.next_value() {
            let kind = task.kind().ok_or(Error::NotReady)?;
            let query = task.query;
            let effect = task.effect;
            let entry = self.queries.get(query)?;
            debug_assert_eq!(entry.task(), Some(slot));
            debug_assert!(!entry.is_resolved());
            let bounds = entry.bounds;
            let value = match task.poll_value(now) {
                Poll::Pending => continue,
                Poll::Ready(value) => value,
            };
            // A callback arriving after either original boundary cannot acquire
            // receipt authority merely because polling it made native progress.
            if bounds.expired(now) {
                self.finish(query, Failure::Fault(Error::Timeout))?;
                return Ok(Some(Event::LateObservation {
                    query,
                    effect,
                    value,
                }));
            }
            let value = match value {
                Ok(value) => value,
                Err(error) => {
                    let receipt_error =
                        self.fail_effect(query, effect, error.reason(), error.spent(), now);
                    return Ok(Some(Event::Failed {
                        query,
                        effect,
                        cause: Cause::Native(error),
                        receipt_error,
                    }));
                }
            };
            let spent = match &value {
                Value::Addresses { spent, .. } | Value::Records { spent, .. } => *spent,
                _ => 0,
            };
            if !kind.accepts(&value) {
                let receipt_error = self.fail_effect(query, effect, Error::Malformed, spent, now);
                return Ok(Some(Event::Failed {
                    query,
                    effect,
                    cause: Cause::Protocol(Error::Malformed),
                    receipt_error,
                }));
            }
            if let Value::Stored(status) = &value
                && *status != 1
            {
                let status = *status;
                let receipt_error = self.fail_effect(query, effect, Error::Storage, spent, now);
                return Ok(Some(Event::Failed {
                    query,
                    effect,
                    cause: Cause::CacheStore(status),
                    receipt_error,
                }));
            }
            let remote_candidate = matches!(&value, Value::Block(_));
            let result = match value {
                Value::Revocation(revoked) => self.resolver.revoked(effect, revoked),
                Value::Cache(block) => {
                    self.resolver
                        .cached_signed(effect, block.as_ref(), now.as_micros())
                }
                Value::Stored(_) => self.resolver.cache_stored(effect, now.as_micros()),
                Value::Service(selector) => self.resolver.service(effect, selector),
                Value::Addresses { addresses, spent } => {
                    self.resolver.addresses(effect, &addresses, spent)
                }
                Value::Records { records, spent } => {
                    self.resolver
                        .resolved_owned(effect, records, spent, now.as_micros())
                }
                Value::Block(block) => {
                    self.resolver
                        .remote_block_owned(effect, block, now.as_micros())
                }
                Value::End => self
                    .resolver
                    .failed(effect, Error::NotFound, now.as_micros()),
            };
            self.collect(query)?;
            let same = !self.queries.get(query)?.is_resolved()
                && self
                    .resolver
                    .effect(query)?
                    .is_some_and(|current| current.id == effect);
            if !same {
                self.retire(query)?;
            } else if remote_candidate {
                // A GET can yield a candidate without registering another wake.
                self.tasks.schedule_guard(slot);
            }
            if remote_candidate
                && same
                && let Err(reason) = result
            {
                return Ok(Some(Event::Ignored {
                    query,
                    effect,
                    reason,
                }));
            }
            if let Err(reason) = result {
                let receipt_error = if same {
                    self.fail_effect(query, effect, reason, spent, now)
                } else {
                    None
                };
                return Ok(Some(Event::Failed {
                    query,
                    effect,
                    cause: Cause::Protocol(reason),
                    receipt_error,
                }));
            }
            return Ok(Some(Event::Observed { query, effect }));
        }
        Ok(None)
    }
    fn prepare(&mut self, now: AbsoluteTime) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        if let Some((query, until)) = self.queries.next_canonical()
            && now >= until
        {
            // A native guard that already failed has an exact deferred
            // receipt. Apply it before the canonical timeout of that query.
            if let Some(failure) = self.queries.take_guard_failure(query)? {
                return Ok(Some(self.apply_guard_failure(query, failure, now)));
            }
            return self.expire(query);
        }
        while let Some(query) = self.queries.next_preparation() {
            if let Some(failure) = self.queries.take_guard_failure(query)? {
                return Ok(Some(self.apply_guard_failure(query, failure, now)));
            }
            self.collect(query)?;
            if let Some(wait) = self.queries.get(query)?.checkpoint() {
                match (self.expiry_eligibility(wait.revision), wait.resume) {
                    (Eligibility::Pending, _) => continue,
                    (Eligibility::Committed, Resume::Result) => {
                        self.queries.complete(query, Completion::Resolved)?;
                    }
                    (Eligibility::Committed, Resume::CachePut) => {
                        self.queries.resume_cache_put(query)?;
                    }
                    (Eligibility::Failed, _) => {
                        self.finish(query, Failure::Fault(Error::Storage))?
                    }
                }
            }
            if self.queries.announce(query)? {
                return Ok(Some(Event::Ready { query }));
            }
            if self.closing || self.queries.get(query)?.is_resolved() {
                continue;
            }
            if let Some(event) = self.start(query, now)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    fn apply_guard_failure(
        &mut self,
        query: QueryId<'a>,
        failure: GuardFailure<'a>,
        now: AbsoluteTime,
    ) -> ProviderEvent<'a, P> {
        let GuardFailure {
            effect,
            reason,
            spent,
        } = failure;
        let receipt_error = self.fail_effect(query, effect, reason, spent, now);
        Event::Failed {
            query,
            effect,
            cause: Cause::Protocol(reason),
            receipt_error,
        }
    }

    fn start(
        &mut self,
        query: QueryId<'a>,
        now: AbsoluteTime,
    ) -> Result<Option<ProviderEvent<'a, P>>, Error> {
        let effect = self.resolver.effect(query)?.ok_or(Error::NotReady)?;
        let id = effect.id;
        let kind = Kind::of(&effect.kind);
        let bounds = self.queries.get(query)?.bounds;
        if bounds.expired(now) {
            return self.expire(query);
        }
        let (effect, cache_check) = if matches!(kind, Kind::CachePut) {
            let cache_check = self.resolver.prepare_cache_put(query, now.as_micros());
            (
                self.resolver.effect(query)?.ok_or(Error::NotReady)?,
                cache_check,
            )
        } else {
            (effect, Ok(0))
        };
        if matches!(cache_check, Err(Error::Storage)) {
            self.finish(query, Failure::Fault(Error::Storage))?;
            return Ok(None);
        }
        if let Ok(revision) = cache_check {
            match self.expiry_eligibility(revision) {
                Eligibility::Committed => (),
                Eligibility::Pending => {
                    self.queries.await_checkpoint(
                        query,
                        CheckpointWait {
                            revision,
                            resume: Resume::CachePut,
                        },
                    )?;
                    return Ok(None);
                }
                Eligibility::Failed => {
                    self.finish(query, Failure::Fault(Error::Storage))?;
                    return Ok(None);
                }
            }
        }
        let result = match cache_check.and_then(|_| self.tasks.reserve()) {
            Ok(reservation) => reservation.start(query, id, kind, || {
                // Recheck after reserving ownership and readiness, before I/O.
                if bounds.expired(now) {
                    return Err(StartError::Expired);
                }
                self.provider
                    .start(&effect.kind, bounds)
                    .map_err(StartError::Provider)
            }),
            Err(reason) => Err(StartError::Local(reason)),
        };
        match result {
            Err(StartError::Expired) => self.expire(query),
            Err(StartError::Local(_)) if bounds.expired(now) => self.expire(query),
            Err(StartError::Local(reason)) => {
                let receipt_error = self.fail_effect(query, id, reason, 0, now);
                Ok(Some(Event::Failed {
                    query,
                    effect: id,
                    cause: Cause::Protocol(reason),
                    receipt_error,
                }))
            }
            Ok(slot) => {
                self.queries.started(query, slot)?;
                // A slow constructor is also charged to the original hard bound.
                if bounds.expired(now) {
                    return self.expire(query);
                }
                Ok(Some(Event::Started { query, effect: id }))
            }
            Err(StartError::Provider(error)) => {
                if bounds.expired(now) {
                    self.finish(query, Failure::Fault(Error::Timeout))?;
                    return Ok(Some(Event::LateRefusal {
                        query,
                        effect: id,
                        error,
                    }));
                }
                let receipt_error = self.fail_effect(query, id, error.reason(), error.spent(), now);
                Ok(Some(Event::Failed {
                    query,
                    effect: id,
                    cause: Cause::Native(error),
                    receipt_error,
                }))
            }
        }
    }
    /// Drive one observation with a genuine same-clock sample. First call
    /// poll_native_guard before acquiring that sample; this method repeats the
    /// native checks so stale supplied samples cannot bypass the native hard.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        now: AbsoluteTime,
    ) -> Poll<Result<ProviderEvent<'a, P>, Error>> {
        if let Some(event) = self.poll_native_guard(cx)? {
            return Poll::Ready(Ok(event));
        }
        for _ in 0..5 {
            let phase = self.phase;
            self.phase = (phase + 1) % 5;
            let event = match phase {
                0 => self.retirement()?,
                1 if !self.closing => self.receive(now)?,
                2 => self.prepare(now)?,
                3 => match self.provider.poll_shared(cx) {
                    Poll::Pending => None,
                    Poll::Ready(event) => Some(Event::Shared(event)),
                },
                4 => {
                    if self.closing {
                        self.refresh.poll_close().map(Event::Refresh)
                    } else {
                        self.refresh
                            .poll(
                                now,
                                |effect, bounds| self.provider.start_refresh(effect, bounds),
                                &mut self.resolver,
                                self.checkpoint.as_ref(),
                            )
                            .map(Event::Refresh)
                    }
                }
                _ => None,
            };
            if let Some(event) = event {
                return Poll::Ready(Ok(event));
            }
        }
        self.park()
    }

    fn park(&mut self) -> Poll<Result<ProviderEvent<'a, P>, Error>> {
        self.queries.reclaim();
        self.tasks.reclaim();
        if self.is_quiescent() && !self.stopped {
            self.stopped = true;
            return Poll::Ready(Ok(Event::Stopped));
        }
        Poll::Pending
    }
}
