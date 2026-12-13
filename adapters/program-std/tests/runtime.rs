//! Actual scoped polling, timer wake, capacity and cleanup witnesses.
#![cfg(feature = "runtime")]
use gnunet_config::{Configuration, Installation, Limits, ProjectData};
use gnunet_program_host::{
    getopt::Options,
    logging::Logger,
    program::{
        self, Defaults, Environment, Failure, Invocation, NlsDisabled, Preparation, Prepared,
        ResolverConnect,
    },
    shared_clock::SharedClock,
};
use gnunet_types::Error;
use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    future::Future,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
fn ready(clock: &SharedClock, interval: &[u8], delta: Option<&[u8]>) -> Result<Prepared, Failure> {
    let mut cfg = Configuration::with_installation(
        Arc::new(ProjectData::default()),
        Installation::empty(),
        Limits::default(),
    )?;
    cfg.set_value(b"testing", b"SPEEDUP_INTERVAL", Some(interval))?;
    if let Some(delta) = delta {
        cfg.set_value(b"testing", b"SPEEDUP_DELTA", Some(delta))?;
    }
    let mut logger = Logger::new(b"owned", 7, true)?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    match program::prepare(
        cfg,
        Invocation {
            binary_name: b"owned",
            help: None,
            select_default_filename: false,
            defaults: Defaults::Explicit(None),
        },
        Options::new(),
        [OsString::from("owned")],
        &Environment {
            arguments: None,
            posixly_correct: false,
            logging: Default::default(),
        },
        &mut NlsDisabled,
        program::PreparationIo::new(&mut logger, clock, &mut out, &mut err),
    )? {
        Preparation::Ready(v) => Ok(*v),
        Preparation::Stopped(_) => Err(Error::Conflict.into()),
    }
}
struct Resolver;
impl ResolverConnect for Resolver {
    fn connect(&mut self, _: Configuration) -> Result<(), Failure> {
        Ok(())
    }
}
fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
}

#[cfg(feature = "parent-stop")]
#[test]
fn taking_a_diagnostic_error_does_not_clear_foreground_stop()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_program_host::{foreground::Stop, logging, policy::Level, reporting::Reporter};
    use std::io;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    let mut logger = Logger::new(b"stop", 42, false)?;
    logger.setup(
        b"stop",
        Some(b"ERROR"),
        None,
        &logging::Environment::default(),
        &logging::Stamp::controlled_utc(1_700_000_000, 0)?,
    )?;
    let reporter = Reporter::new(logger, SharedClock::native(1)?);
    let latch = Rc::new(Cell::new(false));
    let mut stop = Stop::new(None, Rc::clone(&latch), reporter.clone())?;
    let mut context = Context::from_waker(Waker::noop());
    assert!(stop.poll(&mut context).is_pending());
    reporter.message_with_catalog(Level::ERROR, "stop.failure", |_| {
        Err(io::ErrorKind::InvalidData.into())
    });
    assert_eq!(
        reporter.take_error().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert!(stop.stopped());
    assert!(matches!(stop.poll(&mut context), Poll::Ready(Ok(()))));
    assert!(latch.get());
    Ok(())
}

#[cfg(feature = "resolver-broker")]
mod retained {
    use super::*;
    use gnunet_program_host::{
        broker::{TaskOutcome, run_task},
        foreground::{Shutdown, run_retained},
        shared_clock::WallClock,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Wall(AtomicBool);

    impl WallClock for Wall {
        fn wall_us(&self) -> Result<u64, Error> {
            if self.0.load(Ordering::Acquire) {
                Err(Error::Io)
            } else {
                Ok(100_000_000)
            }
        }
    }

    #[test]
    fn cancel_on_drop_retires_captured_owners_even_before_the_first_poll() -> Result<(), Failure> {
        let clock = SharedClock::native(1)?;
        let held = clock.subscribe()?;
        let drops = Rc::new(Cell::new(0));
        let guard = Marker(Rc::clone(&drops));
        let mut started = false;
        let (program, outcome) = runtime()?.block_on(run_task(
            ready(&clock, b"0", None)?,
            &mut Resolver,
            clock.clone(),
            async |_| {
                started = true;
                drop(guard);
                Ok(())
            },
        ));
        assert!(!started);
        assert!(matches!(program, Err(Failure::State(Error::Capacity))));
        assert!(matches!(outcome, TaskOutcome::Missing));
        assert_eq!(drops.get(), 1);
        drop(held);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }

    #[test]
    fn cancel_on_drop_does_not_resume_after_a_scheduler_failure() -> Result<(), Failure> {
        let wall = Arc::new(Wall(AtomicBool::new(false)));
        let clock = SharedClock::new(1, wall.clone())?;
        let drops = Rc::new(Cell::new(0));
        let guard = Marker(Rc::clone(&drops));
        let mut started = false;
        let (program, outcome) = runtime()?.block_on(run_task(
            ready(&clock, b"0", None)?,
            &mut Resolver,
            clock.clone(),
            async |_| {
                started = true;
                wall.0.store(true, Ordering::Release);
                tokio::task::yield_now().await;
                drop(guard);
                Ok(())
            },
        ));
        assert!(started);
        assert!(matches!(program, Err(Failure::State(Error::Io))));
        assert!(matches!(outcome, TaskOutcome::Missing));
        assert_eq!(drops.get(), 1);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }

    #[test]
    fn startup_refusal_requests_stop_before_the_first_poll() -> Result<(), Failure> {
        let clock = SharedClock::native(1)?;
        let held = clock.subscribe()?;
        let stopped = Cell::new(false);
        let completion = runtime()?.block_on(run_retained(
            ready(&clock, b"0", None)?,
            &mut Resolver,
            clock.clone(),
            Shutdown::Explicit,
            || stopped.set(true),
            async { stopped.get() },
        ));
        assert!(matches!(
            completion.program,
            Err(Failure::State(Error::Capacity))
        ));
        assert!(completion.task);
        assert_eq!(completion.admission, None);
        assert_eq!(completion.shutdown, None);
        assert_eq!(clock.listeners()?, 1);
        drop(held);
        Ok(())
    }

    #[test]
    fn scheduler_failure_resumes_only_the_original_cleanup() -> Result<(), Failure> {
        for shutdown in [Shutdown::WhenIdle, Shutdown::Explicit] {
            let wall = Arc::new(Wall(AtomicBool::new(false)));
            let clock = SharedClock::new(1, wall.clone())?;
            let stopped = Cell::new(false);
            let mut starts = 0;
            let completion = runtime()?.block_on(run_retained(
                ready(&clock, b"0", None)?,
                &mut Resolver,
                clock.clone(),
                shutdown,
                || assert!(!stopped.replace(true)),
                async {
                    assert!(!stopped.get());
                    starts += 1;
                    wall.0.store(true, Ordering::Release);
                    tokio::task::yield_now().await;
                    assert!(stopped.get());
                    Err::<(), _>("worker join failed")
                },
            ));
            assert!(matches!(completion.program, Err(Failure::State(Error::Io))));
            assert_eq!(completion.task, Err("worker join failed"));
            assert_eq!(completion.admission, None);
            assert_eq!(completion.shutdown, None);
            assert_eq!(starts, 1);
            assert_eq!(clock.listeners()?, 0);
        }
        Ok(())
    }

    #[test]
    fn completed_task_is_not_polled_again_after_shutdown() -> Result<(), Failure> {
        let clock = SharedClock::native(1)?;
        let stopped = Cell::new(false);
        let completion = runtime()?.block_on(run_retained(
            ready(&clock, b"0", None)?,
            &mut Resolver,
            clock.clone(),
            Shutdown::Explicit,
            || assert!(!stopped.replace(true)),
            async {
                tokio::task::yield_now().await;
                assert!(!stopped.get());
                "worker joined"
            },
        ));
        assert_eq!(completion.program?, 1);
        assert_eq!(completion.task, "worker joined");
        assert_eq!(completion.admission, None);
        assert_eq!(completion.shutdown, None);
        assert!(stopped.get());
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
}

#[cfg(feature = "resolver-broker")]
mod command {
    use super::*;
    use gnunet_program_host::{
        broker::{Command, TaskOutcome, run_resolved},
        reporting::Reporter,
    };
    use gnunet_resolver_broker::{BrokerError, Family};

    const COMMAND: Command = Command {
        name: "TEST",
        activity_site: "test.activity",
        drop_site: "test.drop",
    };

    fn reports(clock: &SharedClock) -> Result<Reporter, Box<dyn std::error::Error>> {
        Ok(Reporter::new(
            Logger::new(b"command", std::process::id(), false)?,
            clock.clone(),
        ))
    }

    #[test]
    fn resolved_task_borrows_main_and_keeps_failed_close_separate()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = SharedClock::native(2)?;
        let (outcome, cleanup) = runtime()?.block_on(run_resolved(
            ready(&clock, b"2s", Some(b"5s"))?,
            clock.clone(),
            Default::default(),
            COMMAND.name,
            COMMAND.activity_site,
            async |mut session| {
                let config = session.main.config;
                tokio::task::yield_now().await;
                assert_eq!(config.get_time(b"testing", b"SPEEDUP_DELTA")?, 5_000_000);
                let context = session.resolver.context()?;
                let mut selection = Configuration::default();
                selection.set_value(b"resolver", b"HOSTNAME", Some(b"127.0.0.1"))?;
                context.connect(selection)?;
                let _pending =
                    context.ip_get(b"remote", Family::Any, gnunet_types::Duration(1_000_000))?;
                session.resolver.close();
                session.resolver.close();
                assert!(matches!(
                    session.resolver.context(),
                    Err(BrokerError::OwnerLost)
                ));
                Err(std::io::Error::other("action failed").into())
            },
        ))?;
        let TaskOutcome::Finished {
            result: Err(error),
            shutdown: None,
        } = outcome
        else {
            return Err("expected the original task failure and successful shutdown".into());
        };
        assert_eq!(error.to_string(), "action failed");
        assert_eq!(cleanup.len(), 1);
        assert!(matches!(
            cleanup[0].downcast_ref::<BrokerError>(),
            Some(BrokerError::Core(Error::WouldBlock))
        ));
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }

    #[test]
    fn command_runs_once_and_startup_refusal_never_invokes_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = runtime()?;
        let mut calls = 0;
        for listeners in [2, 1] {
            let clock = SharedClock::native(listeners)?;
            let result = runtime.block_on(COMMAND.run(
                ready(&clock, b"0", None)?,
                clock.clone(),
                Default::default(),
                &reports(&clock)?,
                async |session| {
                    calls += 1;
                    assert_eq!(clock.listeners()?, 2);
                    assert!(session.resolver.retire().is_none());
                    Ok(())
                },
            ));
            if listeners == 2 {
                result?;
            } else {
                let failure = result.err().ok_or("startup succeeded without a listener")?;
                assert!(
                    failure.to_string().starts_with(
                        "TEST: PROGRAM ended without TEST command completion; cleanup:"
                    )
                );
            }
            assert_eq!(calls, 1);
            assert_eq!(clock.listeners()?, 0);
        }
        Ok(())
    }

    #[test]
    fn command_preserves_original_failure_and_independent_cleanup_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = SharedClock::native(2)?;
        let result = runtime()?.block_on(COMMAND.run(
            ready(&clock, b"0", None)?,
            clock.clone(),
            Default::default(),
            &reports(&clock)?,
            async |session| {
                let context = session.resolver.context()?;
                let mut config = Configuration::default();
                config.set_value(b"resolver", b"HOSTNAME", Some(b"127.0.0.1"))?;
                context.connect(config)?;
                let _pending =
                    context.ip_get(b"remote", Family::Any, gnunet_types::Duration(1_000_000))?;
                *session.native_loss = Some("native closed".into());
                drop(session.resolver);
                Err(std::io::Error::other("original task").into())
            },
        ));
        let failure = result.err().ok_or("task failure was lost")?;
        assert_eq!(
            failure.to_string(),
            format!(
                "TEST: original task; cleanup: {}; cleanup: native closed",
                BrokerError::Core(Error::WouldBlock)
            )
        );
        assert!(
            failure
                .source()
                .is_some_and(|error| error.is::<std::io::Error>())
        );
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }

    #[test]
    fn cancel_drops_the_original_driver_without_resuming_the_task()
    -> Result<(), Box<dyn std::error::Error>> {
        let runtime = runtime()?;
        let _entered = runtime.enter();
        let clock = SharedClock::native(2)?;
        let reports = reports(&clock)?;
        let mut calls = 0;
        {
            let mut command = std::pin::pin!(COMMAND.run(
                ready(&clock, b"0", None)?,
                clock.clone(),
                Default::default(),
                &reports,
                async |session| {
                    calls += 1;
                    std::future::pending::<()>().await;
                    drop(session);
                    Ok(())
                },
            ));
            let mut task = Context::from_waker(Waker::noop());
            assert!(command.as_mut().poll(&mut task).is_pending());
            assert_eq!(clock.listeners()?, 2);
        }
        assert_eq!(calls, 1);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
}

#[test]
fn source_ready_tick_shutdown_disabled_missing_and_repeat_offsets() -> Result<(), Failure> {
    let rt = runtime()?;
    for (interval, delta, shutdown, expected) in [
        (
            b"100ms".as_slice(),
            Some(b"2s".as_slice()),
            false,
            2_000_000,
        ),
        (b"100ms", Some(b"2s"), true, 5_000_000),
        (b"0", Some(b"2s"), false, 5_000_000),
        (b"100ms", Some(b"0"), false, 5_000_000),
        (b"100ms", None, false, 5_000_000),
        (b"forever", Some(b"2s"), false, 2_000_000),
    ] {
        let clock = SharedClock::native(1)?;
        clock.set_offset(5_000_000)?;
        let prepared = ready(&clock, interval, delta)?;
        let clock_read = clock.clone();
        let mut resolver = Resolver;
        let ret = rt.block_on(prepared.run_scheduled(
            &mut resolver,
            clock.clone(),
            0,
            move |_, scope| {
                assert_eq!(clock_read.offset(), Ok(5_000_000));
                if shutdown {
                    assert_eq!(scope.shutdown(), Ok(()));
                }
            },
        ))?;
        assert_eq!(ret, 1);
        assert_eq!(clock.offset()?, expected);
        assert_eq!(clock.stop()?, None);
    }
    let clock = SharedClock::native(1)?;
    let mut resolver = Resolver;
    for expected in [2_000_000, 4_000_000] {
        clock.set_offset(5_000_000)?;
        rt.block_on(ready(&clock, b"100ms", Some(b"2s"))?.run_scheduled(
            &mut resolver,
            clock.clone(),
            0,
            |_, _| {},
        ))?;
        assert_eq!(clock.offset()?, expected);
    }
    Ok(())
}
#[test]
fn speedup_revises_already_pending_logical_timer_instead_of_only_changing_log_text()
-> Result<(), Failure> {
    let rt = runtime()?;
    let clock = SharedClock::native(2)?;
    let prepared = ready(&clock, b"2ms", Some(b"1s"))?;
    let completed = Rc::new(Cell::new(false));
    let result = Rc::clone(&completed);
    let mut resolver = Resolver;
    rt.block_on(async {
        tokio::time::timeout(
            Duration::from_millis(300),
            prepared.run_scheduled(&mut resolver, clock.clone(), 1, move |_, scope| {
                let delay = scope.delay(gnunet_types::RelativeTime::from_micros(3_000_000));
                assert!(delay.is_ok());
                if let Ok(delay) = delay {
                    assert!(
                        scope
                            .spawn(async move {
                                assert_eq!(delay.await, Ok(()));
                                result.set(true);
                            })
                            .is_ok()
                    );
                }
            }),
        )
        .await
        .map_err(|_| Error::WouldBlock)?
    })?;
    assert!(completed.get());
    assert!(clock.offset()? >= 3_000_000);
    Ok(())
}
#[test]
fn configured_entry_advances_the_original_standalone_logical_timer() -> Result<(), Failure> {
    let rt = runtime()?;
    let clock = SharedClock::native(4)?;
    let mut config = Configuration::default();
    config.set_value(b"testing", b"SPEEDUP_INTERVAL", Some(b"2ms"))?;
    config.set_value(b"testing", b"SPEEDUP_DELTA", Some(b"1s"))?;
    let completed = Cell::new(false);
    rt.block_on(async {
        tokio::time::timeout(
            Duration::from_millis(300),
            gnunet_program_host::runtime::run_tasks_with_speedup(
                clock.clone(),
                1,
                config,
                None,
                |_, scope| {
                    let delay = gnunet_program_host::runtime::Delay::after(
                        clock.clone(),
                        gnunet_types::RelativeTime::from_micros(3_000_000),
                    )?;
                    scope.spawn(async {
                        assert_eq!(delay.await, Ok(()));
                        completed.set(true);
                    })?;
                    Ok::<(), Failure>(())
                },
            ),
        )
        .await
        .map_err(|_| Error::WouldBlock)?
    })?;
    assert!(completed.get());
    assert!(clock.offset()? >= 3_000_000);
    Ok(())
}
#[test]
fn leased_callback_cannot_overadmit_and_cancelled_original_ticket_cannot_retire_replacement()
-> Result<(), Failure> {
    let rt = runtime()?;
    let clock = SharedClock::native(1)?;
    let mut resolver = Resolver;
    let observations = Rc::new(RefCell::new(Vec::new()));
    let observed = Rc::clone(&observations);
    rt.block_on(ready(&clock, b"0", Some(b"0"))?.run_scheduled(
        &mut resolver,
        clock.clone(),
        1,
        move |_, scope| {
            let retired = scope.spawn(std::future::pending());
            assert!(retired.is_ok());
            if let Ok(retired) = retired {
                assert_eq!(scope.cancel(retired), Ok(()));
                assert_eq!(scope.cancel(retired), Err(Error::StaleGeneration));
                let context = scope.clone();
                let current = scope.spawn(async move {
                    observed.borrow_mut().push(context.spawn(async {}).err());
                });
                assert!(current.is_ok());
                assert_eq!(scope.cancel(retired), Err(Error::StaleGeneration));
            }
        },
    ))?;
    assert_eq!(*observations.borrow(), [Some(Error::Capacity)]);
    Ok(())
}
struct Marker(Rc<Cell<usize>>);
impl Drop for Marker {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}
#[test]
fn cancelling_run_releases_pending_futures_and_exact_speedup_ticket_without_callback()
-> Result<(), Failure> {
    let rt = runtime()?;
    let entered = rt.enter();
    let clock = SharedClock::native(1)?;
    let prepared = ready(&clock, b"1s", Some(b"1s"))?;
    let drops = Rc::new(Cell::new(0));
    let mark = Marker(Rc::clone(&drops));
    let mut resolver = Resolver;
    let mut run =
        Box::pin(
            prepared.run_scheduled(&mut resolver, clock.clone(), 1, move |_, scope| {
                let retained = scope.clone();
                assert!(
                    scope
                        .spawn(async move {
                            let _mark = mark;
                            let _retained = retained;
                            std::future::pending::<()>().await;
                        })
                        .is_ok()
                );
            }),
        );
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(Pin::as_mut(&mut run).poll(&mut cx), Poll::Pending));
    assert_eq!(drops.get(), 0);
    drop(run);
    assert_eq!(drops.get(), 1);
    assert_eq!(clock.stop()?, None);
    drop(entered);
    Ok(())
}
