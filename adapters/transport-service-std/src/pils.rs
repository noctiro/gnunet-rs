//! Actual PILS source/signature/FEED ownership. No local key loading, key
//! export, private-seed fallback, fake crypto result or cross-MQ replay.
mod jobs;

use crate::{Failure, time::Bounds};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_hello::{AddressSet, Limits as HelloLimits};
use gnunet_pils::{
    Profile,
    client::{
        self as pc, Announcement, Completion, Epoch, FeedDisposition, Identity, Inbound, KeyTarget,
        OperationId, OperationKind,
    },
};
use gnunet_pils_host::client::{self as native, Client};
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::{Error as Fault, Rejected};
use jobs::{Jobs, Kind, Outcome, Row};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// Original failure of an actual matched task, not a wire cancel acknowledgement.
#[derive(Clone, Copy, Debug)]
pub enum Reason {
    /// Logical caller interest stopped; no remote rollback inferred.
    Cancelled,
    /// Original deadline expired.
    Deadline,
    /// Actual source retired; FEED's actual known exposure is retained.
    Lost(Option<FeedDisposition>),
    /// Real PILS response failed validation/refused.
    Refused(pc::Failure),
}
/// Caller-owned bounded metadata is returned only under its original operation.
pub enum Event<'id, J> {
    /// Actual physical source attached, before identity is available.
    Connected(Epoch<'id>),
    /// Real verified public announcement from that original source.
    Identity {
        /// Source-matching observation.
        identity: Identity<'id>,
        /// Actual public key changed.
        changed: bool,
    },
    /// Real signature already checked by the existing pure PILS client.
    Signature {
        /// Original caller metadata.
        origin: J,
        /// Actual returned signer, checked against original expected key.
        peer: EddsaPublicKey,
        /// Exact real signature.
        signature: EddsaSignature,
    },
    /// Original complete FEED write only; no ACK/application/remote availability.
    FeedWritten(J),
    /// Original local/real failure, returning original metadata once.
    Failed {
        /// Same original task.
        origin: J,
        /// Exact local/actual reason.
        reason: Reason,
    },
    /// Actual original MQ is physically retired before this event; all old
    /// jobs fail separately and no pending crypto is replayed to another source.
    SourceLost {
        /// Original physical identity when one attached.
        epoch: Option<Epoch<'id>>,
        /// Actual original cause.
        cause: Failure,
    },
    /// Positive byte/protocol progress without a domain result.
    Activity,
}
enum Notice<'id> {
    Connected(Epoch<'id>),
    Identity {
        identity: Identity<'id>,
        changed: bool,
    },
}

impl<'id> Notice<'id> {
    fn into_event<J>(self) -> Event<'id, J> {
        match self {
            Self::Connected(epoch) => Event::Connected(epoch),
            Self::Identity { identity, changed } => Event::Identity { identity, changed },
        }
    }
}

struct SourceLost<'id> {
    epoch: Option<Epoch<'id>>,
    cause: Failure,
}
/// Explicit bounded native/phase resources; actual PILS source profile supplied.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Actual existing client budgets.
    pub client: native::Limits,
    /// Complete source lifetime.
    pub source: Duration,
    /// Attachment/identity initial budget.
    pub initial: Duration,
    /// First partial input frame bound.
    pub input: Duration,
    /// Original cancelled suffix retirement maximum.
    pub retire: Duration,
    /// Shared limit for original jobs and unread terminal results, at most 32.
    pub jobs: usize,
}
impl Default for Limits {
    fn default() -> Self {
        let timing = gnunet_transport_dv_bridge_host::session::settings::Timing::default();
        Self {
            client: Default::default(),
            source: timing.source,
            initial: timing.initial,
            input: timing.input,
            retire: timing.retirement,
            jobs: 24,
        }
    }
}
#[derive(Debug)]
struct Cause(native::LossCause);
impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PILS original native source: {:?}", self.0)
    }
}
impl std::error::Error for Cause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            native::LossCause::Io(e) => Some(e),
            native::LossCause::Setup(e) => Some(e),
            _ => None,
        }
    }
}
#[derive(Debug)]
struct SourceFailure {
    original: Failure,
    cleanup: Failure,
}
impl std::fmt::Display for SourceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}; independent cleanup: {}",
            self.original, self.cleanup
        )
    }
}
impl std::error::Error for SourceFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.original.as_ref())
    }
}
/// One explicitly polled real source. J is bounded caller metadata (typed
/// original engine/ADD/HELLO tokens), never arbitrary private bytes or authority.
pub struct Pils<'id, J> {
    client: Client<'id, 32>,
    clock: Arc<dyn RuntimeClock>,
    epoch: Option<Epoch<'id>>,
    identity: Option<Identity<'id>>,
    source: Bounds,
    initial: Option<Instant>,
    input: Option<Instant>,
    jobs: Jobs<'id, J>,
    notice: Option<Notice<'id>>,
    loss: Option<SourceLost<'id>>,
    limits: Limits,
    alarm: Option<Pin<Box<Sleep>>>,
    closed: bool,
}
impl<'id, J> Pils<'id, J> {
    /// Prepare the native client and admit job storage on demand.
    pub fn new(
        instance: &'id mut pc::Instance,
        source: EndpointSource,
        profile: Profile,
        hello: HelloLimits,
        limits: Limits,
    ) -> Result<Self, Failure> {
        if limits.jobs == 0 || limits.jobs > 32 {
            return Err(Fault::Capacity.into());
        }
        for d in [limits.source, limits.initial, limits.input, limits.retire] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Fault::InvalidInput.into());
            }
        }
        let clock = source.clock();
        let bounds = Bounds::after(clock.sample()?.now.as_micros(), limits.source)?;
        let initial = Some(
            Instant::now()
                .checked_add(limits.initial)
                .ok_or(Fault::Overflow)?
                .min(bounds.hard),
        );
        let jobs = Jobs::new(limits.jobs)?;
        let client = Client::new(instance, source, profile, limits.client, hello)?;
        Ok(Self {
            client,
            clock,
            epoch: None,
            identity: None,
            source: bounds,
            initial,
            input: None,
            jobs,
            notice: None,
            loss: None,
            limits,
            alarm: None,
            closed: false,
        })
    }
    /// Original jobs still awaiting a terminal from the native client.
    pub fn pending_jobs(&self) -> usize {
        self.jobs.live().len()
    }
    /// Whether the original PILS connection remains usable.
    pub fn reusable(&self) -> bool {
        !self.closed
    }
    /// Real actual-current public observation only.
    pub fn identity(&self) -> Option<Identity<'id>> {
        self.identity
    }
    /// Exact current PILS observation, with the address coverage of its signature profile.
    pub fn announcement(&self) -> Option<Announcement<'_, 'id>> {
        self.client.announcement()
    }
    /// Same canonical source for provider composition.
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    fn job_epoch(&self, bounds: Bounds) -> Result<Epoch<'id>, Fault> {
        if self.closed {
            return Err(Fault::Closed);
        }
        if self.jobs.full() {
            return Err(Fault::Capacity);
        }
        if !bounds.live(self.clock.sample()?.now.as_micros()) {
            return Err(Fault::Deadline);
        }
        self.epoch.ok_or(Fault::NotReady)
    }
    /// Admit a real signature over the immutable exact purpose region, keeping
    /// original metadata on refusal. Actual result must match this physical MQ
    /// and expected signer; same wire RID on another source cannot satisfy it.
    pub fn sign(
        &mut self,
        origin: J,
        expected: EddsaPublicKey,
        region: &[u8],
        bounds: Bounds,
    ) -> Result<OperationId<'id>, Rejected<J>> {
        let epoch = match self.job_epoch(bounds) {
            Ok(e) => e,
            Err(reason) => {
                return Err(Rejected {
                    value: origin,
                    reason,
                });
            }
        };
        let identity = match self.identity {
            Some(i) if i.epoch() == epoch && i.peer() == expected => i,
            _ => {
                return Err(Rejected {
                    value: origin,
                    reason: Fault::NotReady,
                });
            }
        };
        self.submit(origin, epoch, bounds, Kind::Sign(expected), |client| {
            client.sign(region, KeyTarget::Exact(identity))
        })
    }
    /// Actual unsigned FEED on a physically attached MQ. Empty actual address
    /// sets are valid, including bootstrap before a first public identity.
    pub fn feed(
        &mut self,
        origin: J,
        addresses: AddressSet<'_>,
        bounds: Bounds,
    ) -> Result<OperationId<'id>, Rejected<J>> {
        let epoch = match self.job_epoch(bounds) {
            Ok(e) => e,
            Err(reason) => {
                return Err(Rejected {
                    value: origin,
                    reason,
                });
            }
        };
        self.submit(origin, epoch, bounds, Kind::Feed, |client| {
            client.feed_addresses(addresses)
        })
    }

    fn submit(
        &mut self,
        origin: J,
        epoch: Epoch<'id>,
        bounds: Bounds,
        kind: Kind,
        command: impl FnOnce(&mut Client<'id, 32>) -> Result<OperationId<'id>, native::Error>,
    ) -> Result<OperationId<'id>, Rejected<J>> {
        let admission = match self.jobs.reserve() {
            Ok(admission) => admission,
            Err(reason) => {
                return Err(Rejected {
                    value: origin,
                    reason,
                });
            }
        };
        let operation = match command(&mut self.client) {
            Ok(op) => op,
            Err(error) => {
                let reason = match error {
                    native::Error::Protocol(reason) => reason,
                    other => {
                        self.stop(Box::new(other), None);
                        Fault::Io
                    }
                };
                return Err(Rejected {
                    value: origin,
                    reason,
                });
            }
        };
        admission.insert(Row {
            operation,
            epoch,
            origin,
            kind,
            bounds,
            cancelled: false,
            retire: None,
        });
        Ok(operation)
    }
    /// Actual logical cancellation preserves the immutable copied suffix until
    /// operation_quiescent or original physical source retirement. No wire ACK.
    pub fn cancel(&mut self, operation: OperationId<'id>) -> Result<(), Failure> {
        let Some(index) = self
            .jobs
            .live()
            .iter()
            .position(|r| r.operation == operation)
        else {
            if self.client.operation_quiescent(operation)? {
                return Ok(());
            }
            return Err(Fault::Stale.into());
        };
        let row = &mut self.jobs.live_mut()[index];
        if !row.cancelled {
            self.client.cancel(operation)?;
            row.cancelled = true;
            row.retire = Some(
                Instant::now()
                    .checked_add(self.limits.retire)
                    .ok_or(Fault::Overflow)?
                    .min(row.bounds.hard),
            );
        }
        Ok(())
    }
    fn stop(&mut self, cause: Failure, report: Option<&pc::LossReport<'id, 32>>) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut owned_report = None;
        let mut cleanup = None;
        if report.is_none() && self.client.epoch().is_some() {
            match self.client.reconnect() {
                Ok(native::Progress::Lost { report, .. }) => owned_report = Some(report),
                Ok(_) => cleanup = Some(Box::new(Fault::Stale) as Failure),
                Err(error) => cleanup = Some(Box::new(error) as Failure),
            }
        }
        let cause = if let Some(cleanup) = cleanup {
            Box::new(SourceFailure {
                original: cause,
                cleanup,
            }) as Failure
        } else {
            cause
        };
        let report = report.or(owned_report.as_ref());
        let epoch = self.epoch.take();
        let _originals = self.client.close();
        self.identity = None;
        self.initial = None;
        self.input = None;
        self.alarm = None;
        self.jobs.retire(|row| {
            let feed = if matches!(row.kind, Kind::Feed) {
                report.and_then(|r| {
                    r.feeds()
                        .find(|f| f.operation == row.operation)
                        .map(|f| f.disposition)
                })
            } else {
                None
            };
            if row.cancelled {
                Reason::Cancelled
            } else {
                Reason::Lost(feed)
            }
        });
        self.loss = Some(SourceLost { epoch, cause });
    }

    fn next_event(&mut self) -> Option<Event<'id, J>> {
        self.notice
            .take()
            .map(Notice::into_event)
            .or_else(|| self.jobs.take())
            .or_else(|| {
                self.loss
                    .take()
                    .map(|SourceLost { epoch, cause }| Event::SourceLost { epoch, cause })
            })
    }
    /// Actual no-clock physical retirement, returning every original metadata
    /// item through subsequent poll. This is not a new authority or remote erase.
    pub fn close(&mut self) {
        self.stop(Box::new(Fault::Closed), None);
    }
    /// Native guard before any enclosing canonical wait; no IO/decode/crypto.
    pub fn native_guard(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        if self.closed {
            return Ok(());
        }
        let now = Instant::now();
        if now >= self.source.hard
            || self.initial.is_some_and(|at| now >= at)
            || self.input.is_some_and(|at| now >= at)
            || self
                .jobs
                .live()
                .iter()
                .any(|r| now >= r.bounds.hard || r.retire.is_some_and(|at| now >= at))
        {
            self.stop(Box::new(Fault::Deadline), None);
            return Ok(());
        }
        let mut i = 0;
        while let Some(row) = self.jobs.live().get(i) {
            if row.cancelled && self.client.operation_quiescent(row.operation)? {
                self.jobs.complete(i, Outcome::Failed(Reason::Cancelled));
            } else {
                i += 1;
            }
        }
        let due = Some(self.source.hard)
            .into_iter()
            .chain(self.initial)
            .chain(self.input)
            .chain(
                self.jobs
                    .live()
                    .iter()
                    .flat_map(|r| Some(r.bounds.hard).into_iter().chain(r.retire)),
            )
            .min();
        if let Some(at) = due {
            let alarm = self
                .alarm
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            alarm.as_mut().reset(at);
            if alarm.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Ok(())
    }
    fn progress(&mut self, p: native::Progress<'id, 32>) -> Result<(), Failure> {
        match p {
            native::Progress::Connected(epoch) => {
                if self.epoch.is_some() {
                    return Err(Fault::Stale.into());
                }
                self.epoch = Some(epoch);
                self.notice = Some(Notice::Connected(epoch));
            }
            native::Progress::Inbound(Inbound::Identity {
                identity,
                identity_changed,
                ..
            }) => {
                self.input = None;
                if self.epoch != Some(identity.epoch()) {
                    return Err(Fault::Stale.into());
                }
                self.identity = Some(identity);
                self.initial = None;
                self.notice = Some(Notice::Identity {
                    identity,
                    changed: identity_changed,
                });
            }
            native::Progress::Inbound(Inbound::Complete(completion)) => {
                self.input = None;
                let operation = completion.operation();
                let Some((i, row)) = self
                    .jobs
                    .live()
                    .iter()
                    .enumerate()
                    .find(|(_, row)| row.operation == operation)
                else {
                    return Ok(());
                };
                if Some(row.epoch) != self.epoch {
                    return Err(Fault::Stale.into());
                }
                if row.cancelled {
                    self.jobs.complete(i, Outcome::Failed(Reason::Cancelled));
                    return Ok(());
                }
                let outcome = match completion {
                    Completion::Signature {
                        peer, signature, ..
                    } if matches!(row.kind, Kind::Sign(expected) if expected == peer) => {
                        Outcome::Signature { peer, signature }
                    }
                    Completion::Failed { reason, .. } => Outcome::Failed(Reason::Refused(reason)),
                    _ => return Err(Fault::Authentication.into()),
                };
                self.jobs.complete(i, outcome);
            }
            native::Progress::Inbound(Inbound::Ignored) => self.input = None,
            native::Progress::Written(written) => {
                if written.kind == OperationKind::Feed
                    && let Some((i, row)) = self
                        .jobs
                        .live()
                        .iter()
                        .enumerate()
                        .find(|(_, row)| row.operation == written.operation)
                {
                    if Some(row.epoch) != self.epoch || !matches!(row.kind, Kind::Feed) {
                        return Err(Fault::Stale.into());
                    }
                    let outcome = if row.cancelled || written.canceled {
                        Outcome::Failed(Reason::Cancelled)
                    } else {
                        Outcome::FeedWritten
                    };
                    self.jobs.complete(i, outcome);
                }
            }
            native::Progress::Lost { cause, report, .. } => {
                self.stop(Box::new(Cause(cause)), Some(&report))
            }
            native::Progress::Activity { read_bytes, .. } => {
                if read_bytes > 0 && self.input.is_none() {
                    self.input = Some(
                        Instant::now()
                            .checked_add(self.limits.input)
                            .ok_or(Fault::Overflow)?,
                    );
                }
            }
            native::Progress::ConnectRetry { .. } => {}
            native::Progress::Unavailable(error) => return Err(Box::new(error)),
            native::Progress::WaitDeadline => {}
            native::Progress::Closed => self.stop(Box::new(Fault::Closed), None),
        }
        Ok(())
    }
    /// Drive one real source event. Queueing/writing are not fabricated signature
    /// completion. Any fatal result first closes all original native debt.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event<'id, J>, Failure>> {
        if let Err(error) = self.native_guard(cx) {
            self.stop(error, None);
        }
        if let Some(event) = self.next_event() {
            return Poll::Ready(Ok(event));
        }
        if self.closed {
            return Poll::Pending;
        }
        let now = match self.clock.sample() {
            Ok(s) => s.now.as_micros(),
            Err(error) => {
                self.stop(Box::new(error), None);
                return Poll::Ready(Ok(self.next_event().ok_or(Fault::NotReady)?));
            }
        };
        if now >= self.source.expires || self.jobs.live().iter().any(|r| now >= r.bounds.expires) {
            self.stop(Box::new(Fault::Deadline), None);
            return Poll::Ready(Ok(self.next_event().ok_or(Fault::NotReady)?));
        }
        let result = {
            let mut driving = std::pin::pin!(self.client.drive(None));
            driving.as_mut().poll(cx)
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.stop(Box::new(error), None);
                Poll::Ready(Ok(self.next_event().ok_or(Fault::NotReady)?))
            }
            Poll::Ready(Ok(p)) => {
                if let Err(error) = self.progress(p) {
                    self.stop(error, None);
                }
                self.native_guard(cx)?;
                Poll::Ready(Ok(self.next_event().unwrap_or(Event::Activity)))
            }
        }
    }
}
impl<J> Drop for Pils<'_, J> {
    fn drop(&mut self) {
        let _originals = self.client.close();
    }
}
