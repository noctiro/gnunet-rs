//! Public-owner after witnesses; no network, hidden tasks or periodic tick.
#![cfg(feature = "resolver-broker")]
#[cfg(test)]
mod tests {
    use gnunet_config::Configuration;
    use gnunet_program_host::{
        broker::ResolverCleanup,
        logging::Logger,
        reporting::Reporter,
        runtime::run_tasks_fallible,
        shared_clock::{SharedClock, WallClock},
    };
    use gnunet_resolver_broker::{
        BrokerError, Family, FamilyProfile, Limits, LiveConfiguration, Progress, broker,
    };
    use gnunet_types::Error;
    use std::{
        future::Future,
        io,
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };
    struct Wall(AtomicBool);
    impl WallClock for Wall {
        fn wall_us(&self) -> Result<u64, Error> {
            if self.0.load(Ordering::SeqCst) {
                Err(Error::Io)
            } else {
                Ok(100_000_000)
            }
        }
    }
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn waker() -> (Arc<Count>, Waker) {
        let c = Arc::new(Count(AtomicUsize::new(0)));
        let w = Waker::from(c.clone());
        (c, w)
    }
    fn runtime() -> io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
    }
    fn clock(n: usize) -> Result<SharedClock, Error> {
        SharedClock::new(n, Arc::new(Wall(AtomicBool::new(false))))
    }
    fn broker_for(
        clock: &SharedClock,
    ) -> Result<
        (
            gnunet_resolver_broker::Context<2, 64>,
            gnunet_resolver_broker::Driver<2, 64>,
        ),
        BrokerError,
    > {
        broker::<2, 64>(
            LiveConfiguration::new(Configuration::default()),
            Limits::default(),
            FamilyProfile::new(2, 30)?,
            Arc::new(clock.clone()),
        )
    }
    #[test]
    fn service_deadline_and_close_release_the_original_subscription_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = clock(1)?;
        let (_context, driver) = broker_for(&clock)?;
        let reports = Reporter::new(
            Logger::new(b"broker", std::process::id(), false)?,
            clock.clone(),
        );
        let mut cleanup = ResolverCleanup::default();
        let mut resolver = cleanup.attach(driver, "broker.activity");
        let mut task = Context::from_waker(Waker::noop());
        let deadline = Some(tokio::time::Instant::now());
        assert!(matches!(
            resolver.poll(&mut task, &reports, deadline),
            Poll::Ready(Ok(Progress::WaitDeadline))
        ));
        assert_eq!(clock.listeners()?, 1);
        resolver.close();
        assert_eq!(clock.listeners()?, 0);
        assert!(resolver.poll(&mut task, &reports, deadline).is_pending());
        assert!(resolver.retire().is_none());
        cleanup.finish("TEST", Ok(()))
    }

    #[test]
    fn disconnect_refusal_is_collected_once_or_propagated_on_early_exit()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = clock(1)?;
        for explicit in [true, false] {
            let (context, driver) = broker_for(&clock)?;
            let mut config = Configuration::default();
            config.set_value(b"resolver", b"HOSTNAME", Some(b"127.0.0.1"))?;
            context.connect(config)?;
            let _pending =
                context.ip_get(b"remote", Family::Any, gnunet_types::Duration(1_000_000))?;
            let mut cleanup = ResolverCleanup::default();
            let mut resolver = cleanup.attach(driver, "broker.activity");
            if explicit {
                resolver.close();
                let error = resolver.retire().ok_or("disconnect refusal lost")?;
                assert!(matches!(
                    error.downcast_ref::<BrokerError>(),
                    Some(BrokerError::Core(Error::WouldBlock))
                ));
                cleanup.finish("TEST", Ok(()))?;
            } else {
                drop(resolver);
                let original = io::Error::other("startup failed");
                let error = cleanup
                    .finish::<()>("TEST", Err(original.into()))
                    .err()
                    .ok_or("early exit succeeded")?;
                assert_eq!(
                    error
                        .source()
                        .and_then(|cause| cause.downcast_ref::<io::Error>())
                        .map(io::Error::kind),
                    Some(io::ErrorKind::Other)
                );
                assert!(error.to_string().contains(&format!(
                    "independent Resolver close={}",
                    BrokerError::Core(Error::WouldBlock)
                )));
            }
            assert_eq!(clock.listeners()?, 0);
        }
        Ok(())
    }

    #[test]
    fn actual_driver_and_two_provider_timers_all_wake_across_both_poll_orders()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let clock = clock(3)?;
        let (ctx, mut driver) = broker_for(&clock)?;
        let resolution = ctx.resolution_context();
        let mut first = resolution.timer(Duration::from_secs(30))?;
        let mut second = resolution.timer(Duration::from_secs(30))?;
        let (a, wa) = waker();
        let (b, wb) = waker();
        let (c, wc) = waker();
        let mut ca = Context::from_waker(&wa);
        let mut cb = Context::from_waker(&wb);
        let mut cc = Context::from_waker(&wc);
        let mut wait = pin!(driver.drive_waiting(None, |_| {}));
        assert!(wait.as_mut().poll(&mut ca).is_pending());
        assert!(first.as_mut().poll(&mut cb).is_pending());
        assert!(second.as_mut().poll(&mut cc).is_pending());
        clock.set_offset(1)?;
        assert_eq!(
            [
                a.0.load(Ordering::SeqCst),
                b.0.load(Ordering::SeqCst),
                c.0.load(Ordering::SeqCst)
            ],
            [1, 1, 1]
        );
        assert!(second.as_mut().poll(&mut cc).is_pending());
        assert!(first.as_mut().poll(&mut cb).is_pending());
        assert!(wait.as_mut().poll(&mut ca).is_pending());
        clock.set_offset(-1)?;
        assert_eq!(
            [
                a.0.load(Ordering::SeqCst),
                b.0.load(Ordering::SeqCst),
                c.0.load(Ordering::SeqCst)
            ],
            [2, 2, 2]
        );
        assert_eq!(clock.listeners()?, 3);
        Ok(())
    }
    #[test]
    fn timer_capacity_fails_atomically_then_drop_and_completion_each_return_only_their_credit()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let clock = clock(2)?;
        let (ctx, driver) = broker_for(&clock)?;
        let resolution = ctx.resolution_context();
        let timer = resolution.timer(Duration::from_secs(30))?;
        assert_eq!(clock.listeners()?, 2);
        let error = match resolution.timer(Duration::ZERO) {
            Err(e) => e,
            Ok(_) => return Err("capacity was silently ignored".into()),
        };
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(clock.listeners()?, 2);
        assert_eq!(ctx.pending_requests()?, 0);
        drop(timer);
        assert_eq!(clock.listeners()?, 1);
        let mut done = resolution.timer(Duration::ZERO)?;
        let (_, w) = waker();
        assert!(matches!(
            done.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(clock.listeners()?, 1);
        // A completed Future retained by its caller does not retain listener credit.
        let replacement = resolution.timer(Duration::MAX)?;
        assert_eq!(clock.listeners()?, 2);
        drop(done);
        assert_eq!(clock.listeners()?, 2);
        drop(driver);
        assert_eq!(clock.listeners()?, 1);
        drop(replacement);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
    #[test]
    fn broker_requires_its_own_subscription_before_returning_any_owner() -> Result<(), Error> {
        let clock = clock(0)?;
        assert!(matches!(
            broker_for(&clock),
            Err(BrokerError::Core(Error::Capacity))
        ));
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
    #[test]
    fn dropping_driver_drops_its_stored_waker_while_retained_context_and_timer_keep_same_source()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let clock = clock(2)?;
        let (ctx, mut driver) = broker_for(&clock)?;
        let resolution = ctx.resolution_context();
        let mut timer = resolution.timer(Duration::from_secs(30))?;
        let (a, wa) = waker();
        let (b, wb) = waker();
        {
            let mut wait = pin!(driver.drive_waiting(None, |_| {}));
            assert!(
                wait.as_mut()
                    .poll(&mut Context::from_waker(&wa))
                    .is_pending()
            );
        }
        assert!(
            timer
                .as_mut()
                .poll(&mut Context::from_waker(&wb))
                .is_pending()
        );
        drop(wa);
        drop(driver);
        assert_eq!(Arc::strong_count(&a), 1);
        assert_eq!(clock.listeners()?, 1);
        let mut replacement = resolution.timer(Duration::from_secs(30))?;
        let (c, wc) = waker();
        assert!(
            replacement
                .as_mut()
                .poll(&mut Context::from_waker(&wc))
                .is_pending()
        );
        clock.set_offset(5)?;
        assert_eq!(
            [
                a.0.load(Ordering::SeqCst),
                b.0.load(Ordering::SeqCst),
                c.0.load(Ordering::SeqCst)
            ],
            [0, 1, 1]
        );
        drop(ctx);
        drop(timer);
        drop(replacement);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
    #[test]
    fn canceled_drive_future_preserves_original_driver_subscription_and_new_wait_replaces_only_its_waker()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let clock = clock(1)?;
        let (_ctx, mut driver) = broker_for(&clock)?;
        let (a, wa) = waker();
        let (b, wb) = waker();
        {
            let mut old = pin!(driver.drive_waiting(None, |_| {}));
            assert!(
                old.as_mut()
                    .poll(&mut Context::from_waker(&wa))
                    .is_pending()
            );
        }
        assert_eq!(clock.listeners()?, 1);
        {
            let mut new = pin!(driver.drive_waiting(None, |_| {}));
            assert!(
                new.as_mut()
                    .poll(&mut Context::from_waker(&wb))
                    .is_pending()
            );
            clock.set_offset(1)?;
            assert_eq!(
                [a.0.load(Ordering::SeqCst), b.0.load(Ordering::SeqCst)],
                [0, 1]
            );
        }
        drop(driver);
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
    #[test]
    fn timer_sample_failure_retires_original_subscription_and_is_not_timeout_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let wall = Arc::new(Wall(AtomicBool::new(false)));
        let clock = SharedClock::new(2, wall.clone())?;
        let (ctx, _driver) = broker_for(&clock)?;
        let mut timer = ctx.resolution_context().timer(Duration::from_secs(30))?;
        wall.0.store(true, Ordering::SeqCst);
        let (_, w) = waker();
        assert!(matches!(
            timer.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(Err(_))
        ));
        assert_eq!(clock.listeners()?, 1);
        Ok(())
    }
    #[test]
    fn scope_delay_may_outlive_run_but_keeps_its_own_bounded_revision_waiter()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = runtime()?;
        let _entered = rt.enter();
        let clock = clock(2)?;
        let mut escaped = None;
        {
            let mut run = pin!(run_tasks_fallible::<Error>(clock.clone(), 0, |scope| {
                escaped = Some(scope.delay(gnunet_types::RelativeTime::from_micros(30_000_000))?);
                Ok(())
            }));
            let (_, w) = waker();
            assert!(run.as_mut().poll(&mut Context::from_waker(&w)).is_ready());
        }
        assert_eq!(clock.listeners()?, 1);
        let Some(delay) = escaped else {
            return Err("initializer did not create delay".into());
        };
        let mut delay = pin!(delay);
        let (a, w) = waker();
        assert!(
            delay
                .as_mut()
                .poll(&mut Context::from_waker(&w))
                .is_pending()
        );
        clock.set_offset(30_000_000)?;
        assert_eq!(a.0.load(Ordering::SeqCst), 1);
        assert_eq!(
            delay.as_mut().poll(&mut Context::from_waker(&w)),
            Poll::Ready(Ok(()))
        );
        assert_eq!(clock.listeners()?, 0);
        Ok(())
    }
}
