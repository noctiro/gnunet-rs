//! Safe shared foreground; each binary performs once-only inherited-FD capture
//! before logging/config/runtime, then supplies that original owner here.
use crate::{
    Failure,
    server::{Event, Progress, Report, Server},
    startup::{Drive, Turn, Work, turn},
};
use gnunet_config::Configuration;
use gnunet_program_host::{
    program::Prepared, reporting::Reporter, runtime::run_tasks_with_speedup,
    shared_clock::SharedClock,
};
#[cfg(any(feature = "service", feature = "challenge"))]
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_service_runtime::{Activation, BoundListeners, service::ShutdownMode};
use gnunet_service_startup::ParentControl;
use std::{
    cell::RefCell,
    future::poll_fn,
    io::{self, Write},
    rc::Rc,
    sync::Arc,
    task::Poll,
};
use tokio::time::Instant;
mod process;
mod resolver;
mod signals;
pub use crate::startup::Settings;
pub use process::main;
use resolver::Auxiliary;
use signals::Signals;
/// Once-adopted parent descriptors supplied by the first operation in binary main.
pub struct Inherited {
    /// Actual listener inheritance, never copied raw descriptors.
    pub activation: Activation,
    /// Original optional parent-control source.
    pub parent: Option<ParentControl>,
}
fn diagnostic(reports: &Reporter, args: std::fmt::Arguments<'_>) {
    reports.warning("nat.activity", args);
}
fn observe(event: Event, reports: &Reporter) {
    match event {
        Event::Socket(gnunet_service_runtime::accepted::SocketEvent::Failed(e))
            if e.is_emfile() => {}
        Event::Socket(e) => diagnostic(reports, format_args!("NAT socket: {e:?}")),
        Event::AdmissionFailed { peer, error } => diagnostic(
            reports,
            format_args!("NAT original admission {peer:?}: {error}"),
        ),
        Event::Closed { source, cause } => diagnostic(
            reports,
            format_args!("NAT source={} closed: {cause:?}", source.serial()),
        ),
        #[cfg(feature = "service")]
        Event::Discovery(event) => resolver::observe_discovery(event, reports),
        #[cfg(feature = "challenge")]
        Event::Challenge(event) if event.is_failure() => {
            diagnostic(reports, format_args!("NAT challenge: {event:?}"));
        }
        _ => {}
    }
}
#[derive(Debug, Default)]
struct Failures {
    program: Option<Failure>,
    task: Option<Failure>,
    resolver: Option<Failure>,
    retirement: Option<Failure>,
    cleanup_report: Option<Report>,
    report: Option<io::Error>,
}
impl Failures {
    fn finish(self) -> Result<(), Failure> {
        if self.program.is_none()
            && self.task.is_none()
            && self.resolver.is_none()
            && self.retirement.is_none()
            && self.cleanup_report.is_none()
            && self.report.is_none()
        {
            Ok(())
        } else {
            Err(Box::new(self))
        }
    }
}
impl std::fmt::Display for Failures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NAT foreground failures:")?;
        for (label, error) in [
            ("PROGRAM", self.program.as_deref()),
            ("task", self.task.as_deref()),
            ("Resolver cleanup", self.resolver.as_deref()),
            ("helper retirement", self.retirement.as_deref()),
        ] {
            if let Some(e) = error {
                write!(f, " {label}=({e})")?;
            }
        }
        if let Some(e) = &self.report {
            write!(f, " report=({e})")?;
        }
        if let Some(report) = &self.cleanup_report {
            write!(f, " cleanup remains unestablished: {report:?}")?;
        }
        Ok(())
    }
}
impl std::error::Error for Failures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.program
            .as_deref()
            .or(self.task.as_deref())
            .or(self.resolver.as_deref())
            .or(self.retirement.as_deref())
            .or(self.report.as_ref().map(|e| e as &dyn std::error::Error))
    }
}
#[derive(Default)]
struct Deferred {
    resolver: Option<Failure>,
    report: Option<Report>,
}

struct Owners {
    server: Server,
    auxiliary: Auxiliary,
    deferred: Rc<RefCell<Deferred>>,
    reports: Reporter,
    done: bool,
}
impl Drop for Owners {
    fn drop(&mut self) {
        if !self.done {
            self.server
                .abort(&mut |event| observe(event, &self.reports));
            let report = self.server.report();
            if report.pending != 0 || report.unresolved != 0 {
                self.deferred.borrow_mut().report = Some(report);
            }
            diagnostic(
                &self.reports,
                format_args!(
                    "NAT dropped: original sources/helper stop requested; router cleanup/reap unestablished, report={:?}",
                    report
                ),
            );
        }
    }
}
/// Drive the prepared service with the PROGRAM clock and scoped lifetime.
///
/// READY establishes local listener setup. Only NAT discovery owns a Resolver.
///
/// # Errors
///
/// Returns startup, service, retirement or diagnostic failures.
pub async fn scheduled(
    prepared: Prepared,
    clock: SharedClock,
    settings: Settings,
    inherited: Inherited,
    reports: Reporter,
) -> Result<(), Failure> {
    let config = prepared.main().config.duplicate()?;
    #[cfg(any(feature = "service", feature = "challenge"))]
    let runtime_clock: Arc<dyn RuntimeClock> = Arc::new(clock.clone());
    let deferred = Rc::new(RefCell::new(Deferred::default()));
    let result = Rc::new(RefCell::new(None));
    let program = run_tasks_with_speedup(clock, 1, config, None, |config, scope| {
        let destination = Rc::clone(&result);
        let deferred = Rc::clone(&deferred);
        let stop = scope.clone();
        scope.spawn(async move {
            let outcome = run(Inputs {
                config,
                settings,
                inherited,
                deferred,
                #[cfg(any(feature = "service", feature = "challenge"))]
                clock: runtime_clock,
                reports,
            })
            .await;
            *destination.borrow_mut() = Some(outcome);
            if let Err(error) = stop.shutdown() {
                let task = destination.borrow_mut().take().and_then(Result::err);
                *destination.borrow_mut() = Some(
                    Failures {
                        program: Some(Box::new(error)),
                        task,
                        ..Failures::default()
                    }
                    .finish(),
                );
            }
        })?;
        Ok::<(), Failure>(())
    })
    .await;
    let task = match result.borrow_mut().take() {
        Some(outcome) => outcome.err(),
        None if program.is_ok() => Some("PROGRAM ended without NAT task completion".into()),
        None => None,
    };
    let deferred = std::mem::take(&mut *deferred.borrow_mut());
    Failures {
        program: program.err(),
        task,
        resolver: deferred.resolver,
        cleanup_report: deferred.report,
        ..Failures::default()
    }
    .finish()
}
struct Inputs {
    config: Configuration,
    settings: Settings,
    inherited: Inherited,
    deferred: Rc<RefCell<Deferred>>,
    #[cfg(any(feature = "service", feature = "challenge"))]
    clock: Arc<dyn RuntimeClock>,
    reports: Reporter,
}
async fn run(input: Inputs) -> Result<(), Failure> {
    let Inputs {
        config,
        settings,
        inherited,
        deferred,
        #[cfg(any(feature = "service", feature = "challenge"))]
        clock,
        reports,
    } = input;
    let mode = settings.work.mode();
    let listener = settings.listener;
    let shutdown = listener.ports.options.shutdown;
    #[cfg(windows)]
    let unix = listener.ports.unix;
    let mut signals = Signals::new(inherited.parent)?;
    let (server, auxiliary) = match settings.work {
        Work::Auto => (
            Server::new_auto(
                Arc::new(config.project_data().clone()),
                listener.native,
                listener.ports,
            )?,
            Auxiliary::default(),
        ),
        #[cfg(feature = "service")]
        Work::Discovery(settings) => resolver::connect(
            &config,
            *settings,
            listener.native,
            listener.ports,
            clock,
            deferred.clone(),
        )?,
        #[cfg(feature = "challenge")]
        Work::Test(settings) => (
            Server::new_test(
                settings,
                clock,
                Default::default(),
                listener.native,
                listener.ports,
            )?,
            Auxiliary::default(),
        ),
    };
    let mut owners = Owners {
        server,
        auxiliary,
        deferred,
        reports: reports.clone(),
        done: false,
    };
    #[cfg(unix)]
    let binding = BoundListeners::bind(&config, mode.service(), inherited.activation).await;
    #[cfg(windows)]
    let binding = if inherited.activation.is_empty() {
        BoundListeners::bind(&config, mode.service(), inherited.activation).await
    } else {
        BoundListeners::from_activation_with_access(inherited.activation, unix).map_err(Into::into)
    };
    let bound = match binding {
        Ok(b) => b,
        Err(e) => {
            owners.server.abort(&mut |event| observe(event, &reports));
            let cleanup = owners.auxiliary.close().and_then(Result::err);
            owners.done = true;
            return Failures {
                task: Some(e),
                resolver: cleanup,
                ..Failures::default()
            }
            .finish();
        }
    };
    for error in bound.failures() {
        diagnostic(&reports, format_args!("NAT alternate listener: {error}"));
    }
    let ready: Result<bool, Failure> = async {
        let stopped = poll_fn(|cx| {
            Poll::Ready(match signals.stop.poll_stop(cx) {
                Poll::Ready(result) => result.map(|()| true),
                Poll::Pending => Ok(false),
            })
        })
        .await?;
        if stopped {
            return Ok(false);
        }
        if reports.failed() {
            return Err("NAT selected Logger failed before readiness".into());
        }
        {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "READY {} wire=0.29.1 local-listeners=yes connectivity=unproven backend=rust",
                String::from_utf8_lossy(mode.service())
            )
            .and_then(|()| out.flush())?;
        }
        signals.ready(&reports).await?;
        Ok(true)
    }
    .await;
    let outcome = if let Err(error) = ready {
        Err(error)
    } else if matches!(ready, Ok(false)) {
        Ok(())
    } else {
        async {
            let listeners = bound.listeners();
            let mut until = None;
            let mut auxiliary_first = false;
            loop {
                let next = turn(
                    Drive {
                        server: &mut owners.server,
                        listeners: &listeners,
                        until,
                        auxiliary_first,
                    },
                    |cx| {
                        reports.register(cx);
                        if reports.failed() {
                            return Poll::Ready(Err(
                                "NAT selected Logger failed during service operation".into(),
                            ));
                        }
                        signals.stop.poll_stop(cx).map_err(Into::into)
                    },
                    |event| observe(event, &reports),
                    owners.auxiliary.drive(until, &reports),
                )
                .await;
                auxiliary_first = !auxiliary_first;
                match next {
                    Ok(Turn::Stop) if until.is_none() && shutdown == ShutdownMode::Soft => {
                        owners.server.request_shutdown(ShutdownMode::Soft);
                        until = Some(
                            Instant::now()
                                .checked_add(listener.grace)
                                .ok_or("NAT shutdown bound overflow")?,
                        );
                    }
                    Ok(Turn::Stop | Turn::Server(Progress::WaitDeadline)) => {
                        owners.server.abort(&mut |event| observe(event, &reports));
                        break Ok(());
                    }
                    Ok(Turn::Server(Progress::Stopped)) => break Ok(()),
                    Ok(Turn::Auxiliary | Turn::Server(Progress::Activity)) => {}
                    Err(e) => break Err(e),
                }
            }
        }
        .await
    };
    owners.server.abort(&mut |event| observe(event, &reports));
    let retirement = poll_fn(|cx| {
        owners
            .server
            .poll_retirement(cx, &mut |event| observe(event, &reports))
    })
    .await;
    let report = owners.server.report();
    let cleanup = owners.auxiliary.close();
    owners.done = true;
    drop(owners);
    drop(bound);
    let report_io = {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "STOPPED {} actual={report:?} resolver={cleanup:?}",
            String::from_utf8_lossy(mode.service())
        )
        .and_then(|()| out.flush())
    };
    Failures {
        task: outcome.err(),
        retirement: retirement.err(),
        cleanup_report: (report.pending != 0 || report.unresolved != 0).then_some(report),
        resolver: cleanup.and_then(Result::err),
        report: report_io.err(),
        ..Failures::default()
    }
    .finish()
}
