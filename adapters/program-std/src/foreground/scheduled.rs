//! One original foreground future survives PROGRAM task/scheduler cancellation.
//! The caller retains its own stop latch and actual cleanup/deadline contract.
use crate::{
    program::{self, Prepared},
    shared_clock::SharedClock,
};
use std::{cell::Cell, error::Error, fmt, future::Future, rc::Rc};

type Cause = Box<dyn Error>;

/// How the single foreground task ends its PROGRAM scope.
#[derive(Clone, Copy)]
pub enum Shutdown {
    /// Let the scheduler stop when no live task remains.
    WhenIdle,
    /// Request shutdown after completion or refused admission.
    Explicit,
}

/// Independent PROGRAM observations and the actual foreground result.
#[must_use]
pub struct Completion<T> {
    /// Outcome of scheduler startup, polling and retirement.
    pub program: Result<i32, program::Failure>,
    /// Refusal to admit the wrapper, if PROGRAM reached its main callback.
    pub admission: Option<gnunet_types::Error>,
    /// Failure of the explicit shutdown request, if selected and attempted.
    pub shutdown: Option<gnunet_types::Error>,
    /// Terminal output of the original future, including any native cleanup.
    pub task: T,
}

/// Lend one future to PROGRAM and finish it even if the scheduler stops early.
/// The stop callback runs once after PROGRAM returns, before any further poll
/// of the original future. The future must check that signal before new work
/// and own its cleanup bounds. Dropping the outer wait drops the future too.
pub async fn run_retained<T>(
    prepared: Prepared,
    context: &mut impl program::ResolverConnect,
    clock: SharedClock,
    shutdown: Shutdown,
    request_stop: impl FnOnce(),
    original: impl Future<Output = T>,
) -> Completion<T> {
    let mut original = Box::pin(original);
    let mut result = None;
    let mut admission = None;
    let shutdown_error = Cell::new(None);
    let finish = |scope: &crate::runtime::Scope<'_>| {
        if matches!(shutdown, Shutdown::Explicit) {
            shutdown_error.set(scope.shutdown().err());
        }
    };
    let program = prepared
        .run_scoped(context, clock, 1, None, |_, scope| {
            let running = original.as_mut();
            let destination = &mut result;
            let stopping = scope.clone();
            if let Err(error) = scope.spawn(async move {
                *destination = Some(running.await);
                finish(&stopping);
            }) {
                admission = Some(error);
                finish(&scope);
            }
        })
        .await;
    request_stop();
    let task = match result {
        Some(completed) => completed,
        None => original.await,
    };
    Completion {
        program,
        admission,
        shutdown: shutdown_error.into_inner(),
        task,
    }
}

/// All independent terminal facts, including a successful product cleanup when
/// PROGRAM itself failed. No scheduler exit is a fabricated product completion.
struct Failure<T: fmt::Debug> {
    program: Option<Cause>,
    admission: Option<program::Failure>,
    task: Option<Cause>,
    completion: Option<T>,
}
impl<T: fmt::Debug> fmt::Debug for Failure<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Failure")
            .field("program", &self.program)
            .field("admission", &self.admission)
            .field("task", &self.task)
            .field("completion", &self.completion)
            .finish()
    }
}
impl<T: fmt::Debug> fmt::Display for Failure<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PROGRAM foreground lifecycle: {self:?}")
    }
}
impl<T: fmt::Debug + 'static> Error for Failure<T> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.program
            .as_deref()
            .or_else(|| self.admission.as_ref().map(|error| error as &dyn Error))
            .or(self.task.as_deref())
    }
}
/// Run one caller-owned foreground through the shared PROGRAM scheduler.
///
/// Scheduler failure sets the same stop latch and continues polling the exact
/// original future to its real terminal result. The caller must observe that
/// latch before new effects and drive its original bounded cleanup. This helper
/// creates no replacement future, clock, Resolver or proof of physical closure.
/// Independent scheduler/admission/task errors and successful cleanup reports
/// remain available together through the returned owned error.
pub async fn run<const REQUESTS: usize, const ANSWERS: usize, F, T>(
    prepared: Prepared,
    context: &mut gnunet_resolver_broker::Context<REQUESTS, ANSWERS>,
    clock: SharedClock,
    stop: Rc<Cell<bool>>,
    original: F,
) -> Result<T, Cause>
where
    F: Future<Output = Result<T, Cause>>,
    T: fmt::Debug + 'static,
{
    let completion = run_retained(
        prepared,
        context,
        clock,
        Shutdown::WhenIdle,
        || stop.set(true),
        original,
    )
    .await;
    let program = match completion.program {
        Ok(1) => None,
        Ok(code) => Some(Box::new(std::io::Error::other(format!(
            "PROGRAM returned non-invocation code {code}"
        ))) as Cause),
        Err(error) => Some(Box::new(error) as Cause),
    };
    let admission = completion.admission.map(program::Failure::State);
    let result = completion.task;
    if program.is_none() && admission.is_none() {
        return result;
    }
    let (completion, task) = match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    Err(Box::new(Failure {
        program,
        admission,
        task,
        completion,
    }))
}
