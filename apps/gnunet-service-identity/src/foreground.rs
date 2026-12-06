//! One caller-owned SERVICE future, original Server/Worker and shared Resolver.
use crate::{
    Failure,
    lifecycle::{Diagnostics, Grace, Resolver, Terminal},
    settings::Settings,
};
use gnunet_config::Configuration;
use gnunet_identity_host::{
    Error as IdentityError, database,
    server::{self, Progress, Server},
    worker::Worker,
};
use gnunet_program_host::{policy::Level, reporting::Reporter};
use gnunet_resolver_broker::LiveConfiguration;
use gnunet_service_runtime::{
    BoundListeners,
    clock::RuntimeClock,
    service::{Listener, ShutdownMode},
};
use gnunet_service_startup::{ControlReceiver, StopSignals as Signals};
use std::{
    future::{Future, poll_fn},
    io::{self, Write},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

/// Observe already-installed signals without waiting or creating a new task.
async fn before_start(signals: &mut Signals, reports: &Reporter) -> Result<(), Failure> {
    poll_fn(|cx| {
        reports.register(cx);
        if reports.failed() {
            return Poll::Ready(Err(io::Error::other(
                "IDENTITY selected Logger failed before readiness; original error retained",
            )
            .into()));
        }
        match signals.poll_stop(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "IDENTITY stopped before readiness",
            )
            .into())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Ready(Ok(())),
        }
    })
    .await
}

enum Turn {
    Signal,
    DiagnosticStop,
    Deadline,
    Resolver,
    Server(Progress),
}

struct Serving<'a, 'worker> {
    server: Server<'worker>,
    resolver: &'a mut Resolver,
    signals: &'a mut Signals,
    reports: &'a Reporter,
    shutdown: ShutdownMode,
    grace_period: Duration,
    grace: Option<Grace>,
}

impl Serving<'_, '_> {
    async fn run(
        mut self,
        bound: &BoundListeners,
        readiness: InventoryReadiness,
        notify_ready: impl Future<Output = Result<(), Failure>>,
        terminal: &mut Terminal,
    ) {
        terminal.operation = self
            .drive(bound, &mut terminal.diagnostics, readiness, notify_ready)
            .await
            .err();
        self.retire(terminal).await;
    }

    fn poll_turn(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        diagnostics: &mut Diagnostics,
        resolver_first: bool,
    ) -> Poll<Result<Turn, Failure>> {
        self.reports.register(cx);
        // Original native target is checked before either provider can sample
        // the canonical clock or start another socket/worker effect.
        if self.grace.as_mut().is_some_and(|guard| guard.poll(cx)) {
            return Poll::Ready(Ok(Turn::Deadline));
        }
        if self.reports.failed() {
            return Poll::Ready(Ok(Turn::DiagnosticStop));
        }
        if let Poll::Ready(signal) = self.signals.poll_stop(cx) {
            return Poll::Ready(signal.map(|()| Turn::Signal).map_err(Into::into));
        }
        for n in 0..2 {
            if self.grace.as_mut().is_some_and(|guard| guard.poll(cx)) {
                return Poll::Ready(Ok(Turn::Deadline));
            }
            // Resolver diagnostics may fail while that class returns Pending.
            // Do not admit new Server IO later in the same turn after failure.
            if self.reports.failed() {
                return Poll::Ready(Ok(Turn::DiagnosticStop));
            }
            let until = self.grace.as_ref().map(|guard| guard.hard);
            if (n == 0) == resolver_first {
                if let Poll::Ready(result) = self.resolver.poll(cx, until, self.reports) {
                    return Poll::Ready(result.map(|_| Turn::Resolver).map_err(Into::into));
                }
            } else if let Poll::Ready(result) =
                self.server.poll(cx, listeners, until, &mut |event| {
                    diagnostics.observe(self.reports, event);
                })
            {
                return Poll::Ready(result.map(Turn::Server).map_err(Into::into));
            }
        }
        Poll::Pending
    }

    async fn drive(
        &mut self,
        bound: &BoundListeners,
        diagnostics: &mut Diagnostics,
        readiness: InventoryReadiness,
        notify_ready: impl Future<Output = Result<(), Failure>>,
    ) -> Result<(), Failure> {
        before_start(self.signals, self.reports).await?;
        readiness.publish(self.reports)?;
        // The native parent may acknowledge startup only after output flush.
        notify_ready.await?;

        let listeners = bound.listeners();
        let mut resolver_first = false;
        loop {
            let next =
                poll_fn(|cx| self.poll_turn(cx, &listeners, diagnostics, resolver_first)).await;
            resolver_first = !resolver_first;
            match next? {
                Turn::Signal if self.grace.is_none() && self.shutdown == ShutdownMode::Soft => {
                    self.server.request_shutdown(ShutdownMode::Soft);
                    self.grace = Some(Grace::new(self.grace_period)?);
                }
                Turn::Signal
                | Turn::DiagnosticStop
                | Turn::Deadline
                | Turn::Server(Progress::Stopped | Progress::WaitDeadline) => return Ok(()),
                Turn::Resolver | Turn::Server(Progress::Activity) => {}
            }
        }
    }

    async fn retire(&mut self, terminal: &mut Terminal) {
        cleanup_grace(&mut self.grace, terminal, self.grace_period);
        // Close the original physical sources before waiting for the worker.
        let mut observe = |event| terminal.diagnostics.observe(self.reports, event);
        self.server.close_all(&mut observe);
        retire_resolver(self.resolver, terminal);
        let stopped = wait_original(
            self.server
                .shutdown(|event| terminal.diagnostics.observe(self.reports, event)),
            &mut self.grace,
            &mut terminal.grace_elapsed,
            self.reports,
        )
        .await;
        terminal.server = Some(stopped);
    }
}

struct InventoryReadiness {
    generation: u64,
    egos: usize,
    recovered: usize,
}

impl InventoryReadiness {
    fn publish(self, reports: &Reporter) -> Result<(), Failure> {
        let Self {
            generation,
            egos,
            recovered,
        } = self;
        reports.message(
            Level::INFO,
            "identity.ready",
            format_args!(
                "IDENTITY actual listeners, recovered inventory and original Server/Worker prepared; generation={generation} egos={egos} recovered-pending={recovered}"
            ),
        );
        if reports.failed() {
            return Err(io::Error::other(
                "IDENTITY readiness diagnostic failed; original logging error retained",
            )
            .into());
        }
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "READY identity wire=0.29.1 store=rust-marked-snapshot-v1 generation={generation} egos={egos} recovered-pending={recovered} disk-workers=1"
        )?;
        out.flush().map_err(Into::into)
    }
}

fn retire_resolver(resolver: &mut Resolver, terminal: &mut Terminal) {
    if let Some(error) = resolver.close() {
        terminal.resolver = Some(error);
    }
}

/// A native observation budget may expire while actual filesystem IO is still
/// pending. Record that fact once and keep polling the same original join.
async fn wait_original<F: Future>(
    original: F,
    grace: &mut Option<Grace>,
    grace_elapsed: &mut bool,
    reports: &Reporter,
) -> F::Output {
    let mut original = std::pin::pin!(original);
    poll_fn(|cx| {
        reports.register(cx);
        if !*grace_elapsed && grace.as_mut().is_some_and(|guard| guard.poll(cx)) {
            *grace_elapsed = true;
            reports.warning(
                "identity.shutdown.wait",
                format_args!(
                    "IDENTITY original native grace elapsed; original disk drain/join remains pending and is not canceled or reported complete"
                ),
            );
        }
        original.as_mut().poll(cx)
    })
    .await
}

fn cleanup_grace(grace: &mut Option<Grace>, terminal: &mut Terminal, period: Duration) {
    if grace.is_none() {
        match Grace::new(period) {
            Ok(original) => *grace = Some(original),
            Err(error) => terminal.deadline = Some(error),
        }
    }
}

pub(super) struct Inputs {
    pub config: Configuration,
    pub settings: Settings,
    pub bound: BoundListeners,
    pub parent: Option<ControlReceiver>,
    pub clock: Arc<dyn RuntimeClock>,
    pub reports: Reporter,
}

pub(super) async fn run(
    inputs: Inputs,
    notify_ready: impl Future<Output = Result<(), Failure>>,
) -> Result<Terminal, Failure> {
    let Inputs {
        config,
        settings,
        bound,
        parent,
        clock,
        reports,
    } = inputs;
    let mut signals = Signals::new(parent)?;
    for error in bound.failures() {
        reports.warning(
            "identity.listener.alternate",
            format_args!("IDENTITY alternate listener: {error}"),
        );
    }
    before_start(&mut signals, &reports).await?;
    let live = LiveConfiguration::new(config);
    let (_context, original_resolver) = gnunet_resolver_broker::broker::<8, 256>(
        live,
        settings.resolver,
        gnunet_resolver_broker::native_profile()?,
        clock.clone(),
    )?;
    let mut resolver = Resolver::new(original_resolver);
    let mut terminal = Terminal::default();
    // All fallible work after the original Resolver is inside this finally
    // boundary. All fallible work after Worker::start has a second boundary.
    let outcome = async {
        before_start(&mut signals, &reports).await?;
        gnunet_service_runtime::private_parents(&settings.directory)?;
        let database = database::recover(&settings.directory, settings.backend, settings.core)?;
        let recovered = database.recovered_temporaries();
        let (core, store) = database.into_parts();
        let readiness = InventoryReadiness {
            generation: store.generation(),
            egos: core.snapshot().egos().len(),
            recovered,
        };
        before_start(&mut signals, &reports).await?;
        let mut worker = Worker::start(store)?;
        let hosted = async {
            before_start(&mut signals, &reports).await?;
            // Construction only borrows this same explicitly started worker.
            let shutdown = settings.options.shutdown;
            let server = Server::new(
                core,
                &mut worker,
                readiness.generation,
                settings.native,
                server::Ports {
                    options: settings.options,
                    unix: settings.unix,
                    clock,
                },
            )?;
            Serving {
                server,
                resolver: &mut resolver,
                signals: &mut signals,
                reports: &reports,
                shutdown,
                grace_period: settings.grace,
                grace: None,
            }
            .run(&bound, readiness, notify_ready, &mut terminal)
            .await;
            Ok::<(), Failure>(())
        }
        .await;
        // The completed inner future has released its Server/worker borrow.
        // Constructor failure cannot escape to emergency Drop as a claimed join.
        if let Err(error) = hosted {
            terminal.operation = Some(error);
            retire_resolver(&mut resolver, &mut terminal);
            let mut grace = None;
            cleanup_grace(&mut grace, &mut terminal, settings.grace);
            let stopped = wait_original(
                worker.shutdown(|completion| {
                    let (job, actual) = completion.into_parts();
                    reports.debug(
                        "identity.constructor.worker",
                        format_args!(
                            "IDENTITY original constructor cleanup completion job={} successful={}",
                            job.value(),
                            actual.is_ok()
                        ),
                    );
                    if let Err(error) = actual {
                        terminal
                            .diagnostics
                            .observe(&reports, server::Event::StorageFailed(error));
                    }
                }),
                &mut grace,
                &mut terminal.grace_elapsed,
                &reports,
            )
            .await;
            terminal.constructor_worker = Some(stopped.map_err(IdentityError::from));
        }
        Ok::<(), Failure>(())
    }
    .await;
    if let Err(error) = outcome {
        terminal.operation = Some(error);
    }
    retire_resolver(&mut resolver, &mut terminal);
    drop(resolver);
    // Same actual listeners close before their original owned paths unlink.
    drop(bound);
    if terminal.server.is_some() || terminal.constructor_worker.is_some() {
        reports.debug(
            "identity.stopped",
            format_args!(
                "IDENTITY original shutdown={:?}; constructor-worker={:?}; resolver={:?}; grace-elapsed={}",
                terminal.server,
                terminal.constructor_worker,
                terminal.resolver,
                terminal.grace_elapsed
            ),
        );
        terminal.output = {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "STOPPED identity shutdown={:?} constructor-worker={:?} resolver={:?} grace-elapsed={}",
                terminal.server,
                terminal.constructor_worker,
                terminal.resolver,
                terminal.grace_elapsed
            )
            .and_then(|()| out.flush())
            .err()
        };
    }
    // Do not turn a successful shutdown report into a fabricated startup byte.
    // The outer caller retains this exact Terminal for Logger-only failures too.
    Ok(terminal)
}
