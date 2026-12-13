//! Single-task PROGRAM commands retire on cancellation rather than resuming a
//! partially executed command after the scheduler has stopped.
use super::{Broker, BrokerError, Cause, Progress, Reporter, Resolver, ResolverCleanup};
use crate::{
    program::{Failure, Main, Prepared, ResolverConnect},
    shared_clock::SharedClock,
};
use gnunet_resolver_broker::{Limits, LiveConfiguration, RuntimeClock, broker, native_profile};
use std::{cell::Cell, error::Error, fmt, sync::Arc};

/// Caller-polled Resolver with PROGRAM's single-command request and name bounds.
pub type TaskResolver<'scope> = Resolver<'scope, 16, 1024>;

/// Original PROGRAM inputs and caller-polled broker for a single task.
pub struct Resolved<'scope> {
    /// Immutable PROGRAM callback view, valid until the task retires.
    pub main: Main<'scope>,
    /// Configuration shared with endpoint selectors.
    pub live: LiveConfiguration,
    /// Canonical source for Resolver and application deadlines.
    pub clock: Arc<dyn RuntimeClock>,
    /// Physical driver. Closing it leaves any disconnect error with PROGRAM.
    pub resolver: TaskResolver<'scope>,
}

/// Task and shutdown receipts, separate from scheduler and Resolver cleanup.
pub enum TaskOutcome {
    /// PROGRAM stopped without a task result.
    Missing,
    /// The scheduler refused admission before polling the application.
    Rejected {
        /// Admission failure.
        error: gnunet_types::Error,
        /// Independent failure requesting scheduler shutdown.
        shutdown: Option<gnunet_types::Error>,
    },
    /// The application returned and requested scheduler shutdown.
    Finished {
        /// Application result, including its own native cleanup.
        result: Result<(), Cause>,
        /// Independent failure requesting scheduler shutdown.
        shutdown: Option<gnunet_types::Error>,
    },
}

impl TaskOutcome {
    /// Keep the task result separate from any failure to request shutdown.
    /// Construct the caller's missing-completion diagnostic only if needed.
    pub fn into_parts(
        self,
        missing: impl FnOnce() -> Cause,
    ) -> (Result<(), Cause>, Option<gnunet_types::Error>) {
        match self {
            Self::Missing => (Err(missing()), None),
            Self::Rejected { error, shutdown } => (Err(Box::new(error)), shutdown),
            Self::Finished { result, shutdown } => (result, shutdown),
        }
    }
}

/// Run a single cancel-on-drop task with a caller-configured Resolver.
/// Captured owners retire even if PROGRAM fails before the first poll. The
/// scheduler result never substitutes for a missing application completion.
pub async fn run_task(
    prepared: Prepared,
    context: &mut impl ResolverConnect,
    clock: SharedClock,
    work: impl AsyncFnOnce(Main<'_>) -> Result<(), Cause>,
) -> (Result<i32, Failure>, TaskOutcome) {
    let outcome = Cell::new(TaskOutcome::Missing);
    let destination = &outcome;
    let program = prepared
        .run_scoped(context, clock, 1, None, move |main, scope| {
            let stop = scope.clone();
            if let Err(error) = scope.spawn(async move {
                let result = work(main).await;
                destination.set(TaskOutcome::Finished {
                    result,
                    shutdown: stop.shutdown().err(),
                });
            }) {
                destination.set(TaskOutcome::Rejected {
                    error,
                    shutdown: scope.shutdown().err(),
                });
            }
        })
        .await;
    (program, outcome.into_inner())
}

/// Run one task with borrowed PROGRAM inputs. Setup errors return directly;
/// after setup the caller receives the task outcome and independent cleanup
/// failures in scheduler, then Resolver order. Cancellation never resumes work.
pub async fn run_resolved(
    prepared: Prepared,
    clock: SharedClock,
    limits: Limits,
    name: &'static str,
    activity_site: &'static str,
    work: impl AsyncFnOnce(Resolved<'_>) -> Result<(), Cause>,
) -> Result<(TaskOutcome, Vec<Cause>), Cause> {
    let live = LiveConfiguration::new(prepared.main().config.duplicate()?);
    let canonical: Arc<dyn RuntimeClock> = Arc::new(clock.clone());
    let (mut context, driver) = broker(live.clone(), limits, native_profile()?, canonical.clone())?;
    let mut cleanup = ResolverCleanup::default();
    let resolver = cleanup.attach(driver, activity_site);
    let (program, outcome) = run_task(prepared, &mut context, clock, async move |main| {
        work(Resolved {
            main,
            live,
            clock: canonical,
            resolver,
        })
        .await
    })
    .await;
    let mut failures = Vec::<Cause>::new();
    match program {
        Ok(1) => {}
        Ok(code) => failures.push(format!("{name} PROGRAM returned {code}").into()),
        Err(error) => failures.push(Box::new(error)),
    }
    if let Some(error) = cleanup.0 {
        failures.push(error);
    }
    Ok((outcome, failures))
}

/// Diagnostic labels for one command using PROGRAM's shared Resolver.
#[derive(Clone, Copy)]
pub struct Command {
    /// Name used in command and scheduler failures.
    pub name: &'static str,
    /// Selected logger site for physical Resolver activity.
    pub activity_site: &'static str,
    /// Selected logger site for a refused disconnect on cancellation.
    pub drop_site: &'static str,
}

/// Resources borrowed or owned by the one admitted command task.
pub struct Session<'scope> {
    /// Original process configuration, shared with the broker.
    pub live: LiveConfiguration,
    /// Canonical source used by the broker and the command's deadlines.
    pub clock: Arc<dyn RuntimeClock>,
    /// Physical driver, retired explicitly or when this task is dropped.
    pub resolver: CommandResolver<'scope>,
    /// Independent native-source cleanup failure, written only on cancellation.
    pub native_loss: &'scope mut Option<Cause>,
}

/// Scoped driver retaining the command's activity and cancellation diagnostics.
pub struct CommandResolver<'scope> {
    owner: TaskResolver<'scope>,
    reports: &'scope Reporter,
    command: Command,
}

impl CommandResolver<'_> {
    /// Access the original shared context without starting another connection.
    pub fn context(&self) -> Result<Broker<16, 1024>, BrokerError> {
        self.owner.context()
    }

    /// Wait for one broker turn, including the driver's cooperative yield.
    pub async fn drive_waiting(&mut self) -> Result<Progress, BrokerError> {
        let driver = self.owner.driver.as_mut().ok_or(BrokerError::OwnerLost)?;
        driver
            .drive_waiting(None, |event| {
                self.reports.debug(
                    self.owner.activity_site,
                    format_args!("{} Resolver: {event:?}", self.command.name),
                );
            })
            .await
    }

    /// Hand the close error to the command instead of reporting cancellation.
    #[must_use]
    pub fn retire(mut self) -> Option<Cause> {
        self.owner.collect_failure()
    }
}

impl Drop for CommandResolver<'_> {
    fn drop(&mut self) {
        self.owner.close();
        if let Some(error) = &self.owner.cleanup.0 {
            self.reports.warning(
                self.command.drop_site,
                format_args!(
                    "{} canceled PROGRAM Resolver cleanup: {error}",
                    self.command.name
                ),
            );
        }
    }
}

#[derive(Debug)]
struct Failed {
    command: &'static str,
    original: Option<Cause>,
    cleanup: Vec<Cause>,
}

impl fmt::Display for Failed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = &self.original {
            write!(formatter, "{}: {error}", self.command)?;
        }
        for error in &self.cleanup {
            write!(formatter, "; cleanup: {error}")?;
        }
        Ok(())
    }
}

impl Error for Failed {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.cleanup.first().map(Box::as_ref))
    }
}

impl Command {
    fn finish(self, task: Result<(), Cause>, cleanup: Vec<Cause>) -> Result<(), Cause> {
        if task.is_ok() && cleanup.is_empty() {
            return Ok(());
        }
        Err(Box::new(Failed {
            command: self.name,
            original: task.err(),
            cleanup,
        }))
    }

    /// Run exactly one task under PROGRAM's original clock and Resolver. A
    /// scheduler exit without a task result is a failure, not a second attempt.
    /// Task, scheduler, disconnect and native cleanup failures remain ordered.
    pub async fn run(
        self,
        prepared: Prepared,
        clock: SharedClock,
        limits: Limits,
        reports: &Reporter,
        work: impl AsyncFnOnce(Session<'_>) -> Result<(), Cause>,
    ) -> Result<(), Cause> {
        let mut native_loss = None;
        let (outcome, mut failures) = run_resolved(
            prepared,
            clock,
            limits,
            self.name,
            self.activity_site,
            async |session| {
                work(Session {
                    live: session.live,
                    clock: session.clock,
                    resolver: CommandResolver {
                        owner: session.resolver,
                        reports,
                        command: self,
                    },
                    native_loss: &mut native_loss,
                })
                .await
            },
        )
        .await?;
        let (task, shutdown) = outcome.into_parts(|| {
            format!("PROGRAM ended without {} command completion", self.name).into()
        });
        let task = match shutdown {
            None => task,
            Some(error) => self.finish(task, vec![Box::new(error)]),
        };
        if let Some(error) = native_loss {
            failures.push(error);
        }
        self.finish(task, failures)
    }
}
