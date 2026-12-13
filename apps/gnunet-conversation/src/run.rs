use crate::{
    Failure, media,
    options::{Selection, Settings},
    terminal,
};
use gnunet_conversation_client_host::{Bounds, EndpointSource};
use gnunet_program_host::{
    broker::{Resolved, TaskOutcome, TaskResolver as Resolver, run_resolved},
    program::Prepared,
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_service_runtime::clock::{Deadline, RuntimeClock};
use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::Instant;
mod lookup;
mod sources;
mod state;

#[derive(Debug, Default)]
pub(super) struct Facts {
    identity_found: bool,
    identity_result: Option<u32>,
    identity_local: Option<(
        gnunet_identity_client_host::LocalReason,
        gnunet_identity_client_host::Submission,
        Option<u32>,
    )>,
    identity_initialized: bool,
    identity_retired: Option<(usize, usize, usize)>,
    identity_lookup_retired: Option<(usize, usize, usize)>,
    identity_cause: Option<gnunet_identity_client_host::LossCause>,
    pils_observed: bool,
    pils_retained: usize,
    pils_retired: usize,
    pils_cause: Option<gnunet_pils_host::client::LossCause>,
    sdk_first: Option<gnunet_conversation_client_host::Loss>,
    sdk_last: Option<gnunet_conversation_client_host::Loss>,
    sdk_retirements: u64,
    phone_recovery_losses: u64,
    phone_reregistrations: u64,
    last_write: Option<gnunet_conversation_client_host::Receipt>,
    native_write_events: u64,
    retry_first: Option<(&'static str, io::Error)>,
    retry_last: Option<(&'static str, io::Error)>,
    gns_last: Option<gnunet_gns_api_host::lookup::Diagnostics>,
    gns_attempts: u64,
    media_first: Option<media::Report>,
    media_last: Option<media::Report>,
    media_sessions: u64,
    terminal: Option<terminal::Report>,
    cleanup_failed: bool,
    cleanup_errors: [Option<Failure>; 8],
    cleanup_overflow: bool,
}
pub(super) type Shared = Rc<RefCell<Facts>>;
impl Facts {
    fn cleanup(&mut self, error: Failure) {
        self.cleanup_failed = true;
        if let Some(slot) = self.cleanup_errors.iter_mut().find(|e| e.is_none()) {
            *slot = Some(error);
        } else {
            self.cleanup_overflow = true;
        }
    }

    fn retry(&mut self, owner: &'static str, error: io::Error) {
        if self.retry_first.is_none() {
            self.retry_first = Some((owner, error));
        } else {
            self.retry_last = Some((owner, error));
        }
    }
    fn sdk(&mut self, loss: gnunet_conversation_client_host::Loss) {
        self.sdk_retirements = self.sdk_retirements.saturating_add(1);
        if self.sdk_first.is_none() {
            self.sdk_first = Some(loss);
        } else {
            self.sdk_last = Some(loss);
        }
    }
    pub(super) fn media(&mut self, r: media::Report) {
        self.media_sessions = self.media_sessions.saturating_add(1);
        self.cleanup_failed |= r.original.is_some()
            || !r.cleanup.is_empty()
            || r.cleanup_overflow
            || r.undrained != 0
            || r.playback_pending;
        if self.media_first.is_none() {
            self.media_first = Some(r);
        } else {
            self.media_last = Some(r);
        }
    }
}
#[derive(Debug)]
struct Failed {
    original: Option<Failure>,
    cleanup: Vec<Failure>,
    facts: Shared,
}
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Conversation original={:?}; cleanup={:?}; actual bounded observations={:?}",
            self.original,
            self.cleanup,
            self.facts.borrow()
        )
    }
}
impl std::error::Error for Failed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.cleanup.first().map(|e| e.as_ref()))
    }
}
struct Signals(gnunet_service_runtime::signals::Termination);
impl Signals {
    fn new() -> io::Result<Self> {
        gnunet_service_runtime::signals::Termination::new().map(Self)
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_stop(cx)
    }
}
struct Control<'scope> {
    clock: Arc<dyn RuntimeClock>,
    original: Bounds,
    reporter: Reporter,
    signals: Signals,
    resolver: Resolver<'scope>,
    canonical: Pin<Box<Deadline>>,
    native: Pin<Box<tokio::time::Sleep>>,
}
impl Control<'_> {
    fn guard(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        self.reporter.register(cx);
        if self.reporter.failed() {
            return Err("selected Conversation Logger failed".into());
        }
        if let Poll::Ready(result) = self.signals.poll(cx) {
            result?;
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Conversation canceled by original signal",
            )
            .into());
        }
        self.original.check(self.clock.as_ref())?;
        if self.native.as_mut().poll(cx).is_ready() {
            return Err(gnunet_types::Error::Deadline.into());
        }
        match self.canonical.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => return Err(gnunet_types::Error::Deadline.into()),
            Poll::Ready(Err(e)) => return Err(e.into()),
            Poll::Pending => {}
        }
        Ok(())
    }
    async fn next<T>(
        &mut self,
        mut source: impl FnMut(&mut Context<'_>) -> Poll<Result<T, Failure>>,
    ) -> Result<T, Failure> {
        tokio::task::yield_now().await;
        poll_fn(|cx| {
            self.guard(cx)?;
            let activity = self.resolver.poll(cx, &self.reporter, None)?.is_ready();
            self.guard(cx)?;
            let value = source(cx);
            if value.is_pending() && activity {
                cx.waker().wake_by_ref();
            }
            value
        })
        .await
    }
    fn bounded(&self, duration: std::time::Duration) -> Result<Bounds, Failure> {
        let cap = Bounds::after(self.clock.as_ref(), duration)?;
        Ok(cap.capped_by(self.original))
    }
}

pub(super) async fn scheduled(
    prepared: Prepared,
    clock: SharedClock,
    settings: Settings,
    selection: Selection,
    reporter: Reporter,
) -> Result<(), Failure> {
    let facts = Rc::new(RefCell::new(Facts::default()));
    let history = facts.clone();
    let (outcome, mut cleanup) = run_resolved(
        prepared,
        clock,
        Default::default(),
        "Conversation",
        "conversation.resolver.activity",
        async move |session| run(session, settings, selection, reporter, history).await,
    )
    .await?;
    let task: Result<(), Failure> = match outcome {
        TaskOutcome::Missing => {
            Err("PROGRAM ended without its original Conversation owner result".into())
        }
        TaskOutcome::Rejected { error, .. } => Err(Box::new(error)),
        TaskOutcome::Finished {
            result,
            shutdown: None,
        } => result,
        TaskOutcome::Finished {
            result,
            shutdown: Some(error),
        } => Err(Box::new(Failed {
            original: result.err(),
            cleanup: vec![Box::new(error)],
            facts: facts.clone(),
        })),
    };
    if facts.borrow().cleanup_failed {
        cleanup.push(
            "original owner cleanup or terminal restore failed; bounded facts retained".into(),
        );
    }
    match task {
        Ok(()) if cleanup.is_empty() => Ok(()),
        task => Err(Box::new(Failed {
            original: task.err(),
            cleanup,
            facts,
        })),
    }
}
async fn run(
    session: Resolved<'_>,
    settings: Settings,
    selection: Selection,
    reporter: Reporter,
    facts: Shared,
) -> Result<(), Failure> {
    let Resolved {
        resolver,
        live,
        clock,
        main,
    } = session;
    let original = Bounds::after(clock.as_ref(), selection.life)?;
    let canonical = Box::pin(Deadline::at(
        clock.clone(),
        gnunet_types::AbsoluteTime::from_micros(original.expires()),
    )?);
    let native = Box::pin(tokio::time::sleep_until(original.hard()));
    let signals = Signals::new()?;
    let mut control = Control {
        clock,
        original,
        reporter,
        signals,
        resolver,
        canonical,
        native,
    };
    let startup = control.bounded(settings.startup)?;
    let identity = gnunet_identity_client_host::Instance::new();
    let monitor = gnunet_identity_client_host::Instance::new();
    let mut pils = gnunet_pils::client::Instance::new();
    let selectors = sources::Selectors::new(live, &control.resolver)?;
    let source = sources::Sources::new(
        sources::Domains {
            lookup: &identity,
            monitor: &monitor,
            pils: &mut pils,
        },
        &selectors,
        &selection.ego,
        startup,
        &settings,
        facts.clone(),
    )?;
    let mut state = state::State::new(
        main.config,
        settings,
        selection.phone,
        source,
        selectors,
        original,
        facts.clone(),
    )?;
    let mut startup_alarm = Box::pin(tokio::time::sleep_until(startup.hard()));
    let outcome = async {
        while !state.ready() && !state.quit_requested() {
            control
                .next(|cx| {
                    if startup_alarm.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(gnunet_types::Error::Deadline.into()));
                    }
                    state.poll_startup(cx, startup)
                })
                .await?;
        }
        if state.quit_requested() {
            return Ok(());
        }
        state.register()?;
        loop {
            let event = control.next(|cx| state.poll(cx)).await?;
            match state.handle(event, &control)? {
                state::Next::Continue => {}
                state::Next::Quit => break,
                state::Next::Call(name) => {
                    let bound = control.bounded(state.settings.call)?;
                    if lookup::call(&mut state, &mut control, &name, bound).await? {
                        break;
                    }
                }
            }
        }
        Ok::<(), Failure>(())
    }
    .await;
    // Stop every old input and process pipe before independently draining only
    // physical cleanup and the bounded terminal queue. No new call is admitted.
    state.close_sources();
    control.resolver.close();
    state.stop_media();
    let hard = Instant::now()
        .checked_add(state.settings.shutdown)
        .ok_or(gnunet_types::Error::Overflow)?;
    state.begin_cleanup(hard);
    let mut alarm = Box::pin(tokio::time::sleep_until(hard));
    let cleanup = poll_fn(|cx| {
        if state.cleanup_done() {
            return Poll::Ready(Ok::<(), Failure>(()));
        }
        if alarm.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(
                "Conversation shutdown target expired with original owner debt".into(),
            ));
        }
        match state.poll_cleanup(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    })
    .await;
    state.finish();
    match (outcome, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (original, cleanup) => Err(Box::new(Failed {
            original: original.err(),
            cleanup: cleanup.err().into_iter().collect(),
            facts,
        })),
    }
}
