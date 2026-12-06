//! One concrete process owns the original ClockPort and single replay Ledger.
//! Calls are sequential; no RefCell, second clock, worker or fake history port.
mod tasks;

use crate::{
    clock::{self, ClockPort},
    epoch::{self, Epoch, Quiescent},
    session_limit::SessionLimit,
};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_tcp_communicator_core::session::Time;
use gnunet_tcp_communicator_host::{
    Clock,
    history::{HistoryProgress, ReplayHistory, ReplayTask},
};
use gnunet_tcp_replay_host::{self as replay, Ledger, Submission};
use gnunet_types::Error;
use std::{
    fmt, io,
    sync::Arc,
    task::{Context, Poll},
};
use tasks::{Status, Tasks};
/// Supported normal maximum session count times the existing actual per-session
/// replay operation bound. Registry preamble metadata2n does not double physical
/// Manager sessions or this original replay task budget.
pub const MAXIMUM_ENTRIES: usize = SessionLimit::MAX_REPLAY_ENTRIES;
/// Original storage/authorization refusal; successful PS queue admission is
/// never undone or retried because later local reporting failed.
#[derive(Debug)]
pub enum Failure {
    /// Explicit quota/source/operation invariant failure.
    Protocol(Error),
    /// Original local ledger fault with actual publication/cleanup details.
    Ledger(Arc<replay::Failure>),
    /// Original frontier barrier cause; the local floor remains burned.
    Frontier(epoch::Failure),
    /// Original canonical clock/frontier acquisition failure.
    Clock(clock::Failure),
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TCP process replay: {self:?}")
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) => Some(e),
            Self::Ledger(e) => Some(&**e),
            Self::Frontier(e) => Some(e),
            Self::Clock(e) => Some(e),
        }
    }
}
/// Both independent actual first operation and clock failures. Taking this
/// report does not reset the permanent failure latch.
#[derive(Debug)]
pub struct Failures {
    /// Original process/history operation failure.
    pub operation: Option<Failure>,
    /// Independent original ClockPort failure.
    pub clock: Option<clock::Failure>,
}
impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TCP process failures: {self:?}")
    }
}
impl std::error::Error for Failures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.operation
            .as_ref()
            .map(|v| v as &dyn std::error::Error)
            .or_else(|| self.clock.as_ref().map(|v| v as &dyn std::error::Error))
    }
}
/// Constructor rejection retains both exact original owners for explicit cleanup.
pub struct Rejected {
    /// Actual refusal before ownership is accepted.
    pub error: Failure,
    /// Original clock and worker owners; no substitute is created.
    pub resources: Box<Resources>,
}
impl fmt::Debug for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rejected")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for Rejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for Rejected {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}
/// Actual original resources, initialized and Bound before ProcessPorts admission.
pub struct Resources {
    /// Same process clock/frontier owner.
    pub clock: ClockPort,
    /// Same initialized/recovered single-worker ledger owner.
    pub ledger: Ledger,
}
/// Actual worker join plus independent original operation/clock failures.
#[derive(Debug)]
pub struct Shutdown {
    /// Original ledger drain/join report, not a guessed shutdown.
    pub ledger: replay::Shutdown,
    /// Original independent causes, if any.
    pub failures: Option<Failures>,
    /// First real local drain refusal, independently of its retained cause.
    pub drain: Option<Error>,
}
/// The original clock and replay ledger share one bounded set of live tasks.
/// The in-flight write retains its original token through physical completion.
pub struct ProcessPorts {
    clock: ClockPort,
    ledger: Ledger,
    tasks: Tasks,
    source: Option<ReplayTask>,
    failed: bool,
    first: Option<Failure>,
    reported: bool,
    closing: bool,
    joined: bool,
    uncertain: bool,
}
impl ProcessPorts {
    /// Validate the live task limit and attach the exact Bound catalog.
    /// Rejection returns both original resources.
    pub fn adopt(mut resources: Resources, maximum: usize) -> Result<Self, Rejected> {
        let prepared = (|| -> Result<Tasks, Failure> {
            let tasks = Tasks::new(maximum).map_err(Failure::Protocol)?;
            let catalog = resources.ledger.catalog().map_err(Failure::Protocol)?;
            if !catalog.is_bound() {
                return Err(Failure::Protocol(Error::NotReady));
            }
            resources
                .clock
                .attach_catalog(&catalog)
                .map_err(Failure::Clock)?;
            Ok(tasks)
        })();
        match prepared {
            Ok(tasks) => Ok(Self {
                clock: resources.clock,
                ledger: resources.ledger,
                tasks,
                source: None,
                failed: false,
                first: None,
                reported: false,
                closing: false,
                joined: false,
                uncertain: false,
            }),
            Err(error) => Err(Rejected {
                error,
                resources: Box::new(resources),
            }),
        }
    }
    /// Actual process source used by the original Resolver/client/address owner.
    #[must_use]
    pub fn source(&self) -> Arc<dyn RuntimeClock> {
        self.clock.source()
    }
    /// Admit only this actual identity/ledger-bound original process epoch.
    pub fn begin_epoch(&mut self, peer: EddsaPublicKey) -> Result<Epoch, clock::Failure> {
        self.clock.begin_epoch(peer)
    }
    /// Last real successful time, for exact clock-free peer retirement only.
    #[must_use]
    pub fn last_time(&self) -> Option<Time> {
        self.clock.last_time()
    }
    /// Retain all independent first causes without clearing permanent refusal.
    pub fn take_failure(&mut self) -> Option<Failures> {
        let operation = self.first.take();
        let clock = self.clock.take_failure();
        if operation.is_none() && clock.is_none() {
            None
        } else {
            Some(Failures { operation, clock })
        }
    }
    fn fail(&mut self, error: Failure, uncertain: bool) -> Error {
        self.failed = true;
        self.uncertain |= uncertain;
        if self.first.is_none() {
            self.first = Some(error);
        }
        if uncertain {
            Error::OutcomeUnknown
        } else {
            Error::Io
        }
    }
    fn bind_task(&mut self, task: &ReplayTask) -> Result<(), Error> {
        if self.failed || self.closing {
            return Err(Error::Closed);
        }
        if let Some(source) = &self.source {
            if !source.same_process(task) {
                return Err(Error::Stale);
            }
        } else {
            self.source = Some(task.clone());
        }
        Ok(())
    }
    /// Gate new replay work, keeping original worker and callback debts alive.
    /// Existing peers may still use their original clock for graceful cleanup.
    pub fn begin_stop(&mut self) {
        self.closing = true;
    }
    /// Refuse canonical work without discarding original worker/job ownership.
    /// shutdown must still actually drain/join before finish can clean an epoch.
    pub fn close(&mut self) {
        self.begin_stop();
        self.clock.close();
    }
    /// Real drain/join after original Pool/service work has retired. This samples
    /// no new clock. Every original ledger outcome is observed before actual join.
    pub async fn shutdown(&mut self, mut observe: impl FnMut(HistoryProgress)) -> Shutdown {
        self.closing = true;
        self.clock.close();
        self.ledger.begin_close();
        let uncertain = self.uncertain;
        self.tasks.begin_shutdown(|task| {
            observe(HistoryProgress::Retired { task, uncertain });
        });
        let mut drain = None;
        while !self.ledger.is_drained() || !self.tasks.is_empty() {
            match std::future::poll_fn(|cx| self.poll_history(cx)).await {
                Ok(event) => observe(event),
                Err(error) => {
                    if drain.is_none() {
                        drain = Some(error);
                    }
                    if !self.failed {
                        self.fail(Failure::Protocol(error), true);
                    }
                }
            }
        }
        let ledger = self.ledger.shutdown(|_| {}).await;
        self.joined = ledger.stopped.is_some() && ledger.join.is_none();
        if let Some(error) = &ledger.original {
            self.failed = true;
            self.uncertain |= error.uncertain;
        }
        if ledger.join.is_some() {
            self.uncertain = true;
        }
        Shutdown {
            ledger,
            failures: self.take_failure(),
            drain,
        }
    }
    /// Clean only the actual original quiescent Pool after ledger physical join.
    /// Unknown persistence cannot be converted to a clean process by this method.
    pub fn finish_epoch(&mut self, proof: Quiescent) -> Result<(), epoch::FinishRejected> {
        if !self.joined || self.uncertain || !self.tasks.is_empty() {
            return Err(epoch::FinishRejected {
                proof,
                error: epoch::Failure {
                    cleanup: None,
                    stage: epoch::Stage::BackendQuarantine,
                    outcome: epoch::Outcome::Unknown,
                    cause: io::Error::other("original replay worker/debt not certainly joined"),
                },
            });
        }
        self.clock.finish_epoch(proof)
    }
}
impl Clock for ProcessPorts {
    fn read(&mut self) -> Result<Time, Error> {
        if self.failed {
            return Err(Error::OutcomeUnknown);
        }
        self.clock.read()
    }
    fn revision(&self) -> u64 {
        self.clock.revision()
    }
    fn poll_change(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.clock.poll_change(cx)
    }
}
impl ReplayHistory for ProcessPorts {
    fn local_floor(&mut self, task: &ReplayTask) -> Result<Option<u64>, Error> {
        self.bind_task(task)?;
        self.ledger.catalog()?.floor(task.peer(), task.kind())
    }
    fn poll_store(
        &mut self,
        cx: &mut Context<'_>,
        task: &ReplayTask,
        value: u64,
    ) -> Poll<Result<(), Error>> {
        self.bind_task(task)?;
        if value < task.stamp() {
            return Poll::Ready(Err(Error::Stale));
        }
        if self.tasks.has_retired(task)? {
            return Poll::Ready(Err(Error::Stale));
        }
        if let Some(write) = self.tasks.publication(task)? {
            return if write.retiring() || value < write.value {
                Poll::Ready(Err(Error::Stale))
            } else {
                Poll::Pending
            };
        }
        if let Some(saved) = self.tasks.settled_mut(task)? {
            if value < saved.value {
                return Poll::Ready(Err(Error::Stale));
            }
            match &saved.status {
                Status::Ready(permit) if saved.value == value => {
                    return Poll::Ready(self.clock.validate_replay(permit));
                }
                Status::Floor(_) if saved.value == value => {
                    let Status::Floor(floor) = std::mem::replace(&mut saved.status, Status::Spent)
                    else {
                        return Poll::Ready(Err(Error::Stale));
                    };
                    if floor.peer() != task.peer()
                        || floor.kind() != task.kind()
                        || floor.stamp() != value
                    {
                        return Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)));
                    }
                    return match self.clock.authorize_replay(floor) {
                        Ok(permit) => {
                            saved.status = Status::Ready(permit);
                            Poll::Ready(Ok(()))
                        }
                        Err(rejected) => {
                            let uncertain = rejected.error.outcome == epoch::Outcome::Unknown;
                            Poll::Ready(
                                Err(self.fail(Failure::Frontier(rejected.error), uncertain)),
                            )
                        }
                    };
                }
                Status::Floor(_) | Status::Ready(_) => {}
                Status::Spent => return Poll::Ready(Err(Error::Stale)),
            }
        }
        // A higher verified value may replace only settled work. The original
        // permit stays in the table if the worker refuses the new publication.
        if self.tasks.has_publication() {
            return Poll::Pending;
        }
        self.tasks.reserve_submission(task)?;
        match self.ledger.submit(task.peer(), task.kind(), value) {
            Ok(submission) => {
                let already_durable = matches!(submission, Submission::Known(_));
                self.tasks.submit(task, value, submission);
                if already_durable {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(Error::WouldBlock) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn store_admitted(&mut self, task: &ReplayTask, value: u64) {
        let Ok(Some(saved)) = self.tasks.settled_mut(task) else {
            self.fail(Failure::Protocol(Error::Stale), true);
            return;
        };
        if saved.value != value || !matches!(saved.status, Status::Ready(_)) {
            self.fail(Failure::Protocol(Error::Stale), true);
            return;
        }
        saved.status = Status::Spent;
    }
    fn retire_history(&mut self, task: &ReplayTask) -> Result<(), Error> {
        if let Some(source) = &self.source
            && !source.same_process(task)
        {
            return Err(Error::Stale);
        }
        self.tasks.retire(task, &mut self.ledger)
    }
    fn poll_history(&mut self, cx: &mut Context<'_>) -> Poll<Result<HistoryProgress, Error>> {
        if let Some(task) = self.tasks.take_retired() {
            return Poll::Ready(Ok(HistoryProgress::Retired {
                task,
                uncertain: self.uncertain,
            }));
        }
        if self.failed && !self.reported {
            self.reported = true;
            return Poll::Ready(Err(Error::OutcomeUnknown));
        }
        match self.ledger.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(replay::Progress::Persisted(floor)) => {
                let Some(write) = self.tasks.take_publication(floor.token()) else {
                    return Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)));
                };
                if !write.matches_floor(&floor) {
                    self.tasks.complete(write, Status::Spent);
                    return Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)));
                }
                let status = if self.closing || write.retiring() {
                    Status::Spent
                } else {
                    Status::Floor(floor)
                };
                self.tasks.complete(write, status);
                Poll::Ready(Ok(HistoryProgress::Activity))
            }
            Poll::Ready(replay::Progress::Retired { token, .. }) => {
                let Some(write) = self.tasks.take_publication(&token) else {
                    return Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)));
                };
                self.tasks.complete(write, Status::Spent);
                Poll::Ready(Ok(HistoryProgress::Activity))
            }
            Poll::Ready(replay::Progress::Failed { token, error }) => {
                let matched = if let Some(token) = token {
                    if let Some(write) = self.tasks.take_publication(&token) {
                        self.tasks.complete(write, Status::Spent);
                        true
                    } else {
                        false
                    }
                } else {
                    !self.tasks.has_publication()
                };
                let incomplete = self.ledger.is_drained() && self.tasks.end_without_receipt();
                let uncertain = error.uncertain || !matched || incomplete;
                let reason = self.fail(Failure::Ledger(error), uncertain);
                self.reported = true;
                Poll::Ready(Err(reason))
            }
            Poll::Ready(replay::Progress::Drained) => {
                if self.tasks.end_without_receipt() {
                    Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)))
                } else if self.closing {
                    Poll::Ready(Ok(HistoryProgress::Activity))
                } else {
                    Poll::Ready(Err(self.fail(Failure::Protocol(Error::Closed), true)))
                }
            }
            Poll::Ready(replay::Progress::Initialized(_) | replay::Progress::Bound(_)) => {
                Poll::Ready(Err(self.fail(Failure::Protocol(Error::Stale), true)))
            }
        }
    }
}
