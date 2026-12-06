//! Native NAT command scheduling, diagnostics and resource retirement.
use crate::Failure;
use gnunet_client_host::resolution::SharedResolution;
use gnunet_config::Configuration;
use gnunet_program_host::{program::Prepared, reporting::Reporter, shared_clock::SharedClock};
use gnunet_resolver_broker::LiveConfiguration as ResolverConfiguration;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_service_startup::{ClientStartup, StopSignals};
use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;
#[cfg(feature = "auto-command")]
pub mod auto;
mod command;
#[cfg(feature = "monitor-command")]
pub mod monitor;
mod resolver;
use command::Command;
use resolver::Resolver;
type Signals = StopSignals;
fn diagnostic(reports: &Reporter, args: std::fmt::Arguments<'_>) {
    reports.warning("nat.cli.activity", args);
}
/// Run one actual shared PROGRAM task; actual query/test output controls return,
/// while service/Resolver shutdown errors remain independent real failures.
async fn scheduled<C: Command>(
    prepared: Prepared,
    clock: SharedClock,
    action: C::Action,
    startup: ClientStartup,
    reports: Reporter,
) -> Result<(), Failure> {
    let signals = StopSignals::for_client(startup.parent)?;
    let config = prepared.main().config.duplicate()?;
    let runtime: Arc<dyn RuntimeClock> = Arc::new(clock.clone());
    let live = ResolverConfiguration::new(config.duplicate()?);
    let (mut context, resolver) = gnunet_resolver_broker::broker::<64, 1024>(
        live,
        gnunet_resolver_broker::Limits {
            max_frame_bytes: 65535,
            io_chunk_bytes: 65535,
            max_queued_frames: 64,
        },
        gnunet_resolver_broker::native_profile()?,
        runtime,
    )?;
    let resolution = context.resolution_context();
    let deferred = Rc::new(RefCell::new(None));
    let resolver = Resolver::new(resolver, deferred.clone());
    let task_reports = reports.clone();
    let result = Rc::new(RefCell::new(None));
    let receiving = Rc::clone(&result);
    let program = prepared
        .run_scheduled(&mut context, clock, 1, move |_main, scope| {
            let destination = Rc::clone(&receiving);
            let stop = scope.clone();
            if let Err(error) = scope.spawn(async move {
                let completed =
                    run::<C>(config, action, resolver, resolution, signals, task_reports).await;
                *destination.borrow_mut() = Some(completed);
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
            }) {
                *receiving.borrow_mut() = Some(Err(error.into()));
                if let Err(error) = scope.shutdown() {
                    let task = receiving.borrow_mut().take().and_then(Result::err);
                    *receiving.borrow_mut() = Some(
                        Failures {
                            program: Some(Box::new(error)),
                            task,
                            ..Failures::default()
                        }
                        .finish(),
                    );
                }
            }
        })
        .await;
    let task = result
        .borrow_mut()
        .take()
        .unwrap_or_else(|| Err("PROGRAM ended without NAT CLI task completion".into()))
        .err();
    let program = match program {
        Ok(1) => None,
        Ok(code) => Some(format!("NAT CLI PROGRAM returned {code}").into()),
        Err(error) => Some(Box::new(error) as Failure),
    };
    let resolver = deferred
        .borrow_mut()
        .take()
        .map(|error| Box::new(error) as Failure);
    gnunet_program_host::service::retain_diagnostic(
        Failures {
            program,
            task,
            resolver,
        }
        .finish(),
        reports.take_error(),
    )
}
#[derive(Debug, Default)]
struct Failures {
    program: Option<Failure>,
    task: Option<Failure>,
    resolver: Option<Failure>,
}
impl Failures {
    fn finish(self) -> Result<(), Failure> {
        if self.program.is_none() && self.task.is_none() && self.resolver.is_none() {
            Ok(())
        } else {
            Err(Box::new(self))
        }
    }
}
impl std::fmt::Display for Failures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NAT CLI failures:")?;
        for (name, error) in [
            ("PROGRAM", self.program.as_deref()),
            ("action", self.task.as_deref()),
            ("Resolver cleanup", self.resolver.as_deref()),
        ] {
            if let Some(e) = error {
                write!(f, " {name}=({e})")?;
            }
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
    }
}
struct Execution<'a> {
    config: &'a Configuration,
    resolution: SharedResolution,
    signals: &'a mut Signals,
    reports: &'a Reporter,
}

async fn run<C: Command>(
    config: Configuration,
    action: C::Action,
    mut resolver: Resolver,
    resolution: SharedResolution,
    mut signals: Signals,
    reports: Reporter,
) -> Result<(), Failure> {
    let result = {
        let mut resolving = std::pin::pin!(resolver::drive(&mut resolver.driver, &reports));
        let mut action = std::pin::pin!(C::execute(
            action,
            Execution {
                config: &config,
                resolution,
                signals: &mut signals,
                reports: &reports,
            }
        ));
        let mut first = false;
        poll_fn(|cx| {
            reports.register(cx);
            for n in 0..2 {
                if reports.failed() {
                    return Poll::Ready(Err("NAT CLI selected Logger failed".into()));
                }
                if (n == 0) == first {
                    if let Poll::Ready(result) = action.as_mut().poll(cx) {
                        return Poll::Ready(result);
                    }
                } else if let Poll::Ready(result) = resolving.as_mut().poll(cx) {
                    return Poll::Ready(result.map_err(Failure::from));
                }
            }
            first = !first;
            Poll::Pending
        })
        .await
    };
    let cleanup = resolver.close();
    Failures {
        task: result.err(),
        resolver: cleanup.err().map(|e| Box::new(e) as Failure),
        ..Failures::default()
    }
    .finish()
}
fn interval(c: &Configuration, key: &[u8], default: u64) -> Result<Duration, Failure> {
    let n = c.get_optional_time(b"nat-rust", key)?.unwrap_or(default);
    let d = Duration::from_micros(n);
    if n == 0 || n == u64::MAX || Instant::now().checked_add(d).is_none() {
        return Err("NAT CLI bounds must be finite and nonzero".into());
    }
    Ok(d)
}
