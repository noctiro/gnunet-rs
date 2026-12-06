//! Operation identity and terminal delivery without a native connection.

use gnunet_peerstore_client_host::{
    Cancel, Client, EndpointSource, Error, Filter, Instance, Limits, LossCause, Outcome, Progress,
    Reason, Submission,
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    hello::{AddOutcome, AddProgress, HelloAdd, Options as HelloOptions},
};
use gnunet_types::Error as ProtocolError;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::Duration;

type Failure = Box<dyn std::error::Error>;
const FILTER: Filter<'static> = Filter {
    peer: None,
    subsystem: Some(b"peerstore"),
    key: None,
};
const HELLO: &[u8] = include_bytes!("../../../crates/gnunet-hello/tests/fixtures/normal.message");
fn hello_options(now: AbsoluteTime) -> HelloOptions {
    HelloOptions {
        profile: gnunet_hello::SignatureProfile::Gnunet029,
        hello: gnunet_hello::Limits {
            maximum_addresses: 16,
            maximum_input_bytes: HELLO.len(),
            maximum_address_bytes: HELLO.len(),
        },
        now,
        bounds: None,
        grace: Duration::from_secs(1),
    }
}

fn source(clock: Arc<dyn RuntimeClock>) -> EndpointSource {
    EndpointSource::unix_with_clock("unused.sock".into(), clock)
}

#[test]
fn retired_and_foreign_tokens_cannot_control_a_reused_slot() -> Result<(), Failure> {
    let clock = Arc::new(SystemClock);
    let expires = clock.sample()?.now.as_micros() + 5_000_000;
    let limits = Limits {
        operations: 2,
        ..Limits::default()
    };
    let mut instance = Instance::new();
    let mut other = Instance::new();
    let mut client = Client::new(&mut instance, source(clock.clone()), limits)?;
    let mut other = Client::new(&mut other, source(clock), limits)?;
    let retired = client.iterate(FILTER, expires)?;
    let live = client.iterate(FILTER, expires)?;
    let foreign = other.iterate(FILTER, expires)?;
    assert_eq!(retired.diagnostic(), foreign.diagnostic());
    assert!(matches!(
        client.credit(foreign),
        Err(Error::Protocol(ProtocolError::Stale))
    ));
    assert!(matches!(
        client.iterate(FILTER, expires),
        Err(Error::Protocol(ProtocolError::Capacity))
    ));
    assert_eq!(client.cancel(retired)?, Cancel::Unsent);
    assert!(matches!(
        client.iterate(FILTER, expires),
        Err(Error::Protocol(ProtocolError::WouldBlock))
    ));
    assert!(matches!(
        client.next_event(),
        Some(Progress::Completed {
            operation,
            outcome: Outcome::Local {
                reason: Reason::Cancelled,
                submission: Submission::Unsent,
            },
            ..
        }) if operation == retired
    ));
    let replacement = client.iterate(FILTER, expires)?;
    assert!(replacement.diagnostic() > live.diagnostic());
    assert!(matches!(
        client.cancel(retired),
        Err(Error::Protocol(ProtocolError::Stale))
    ));
    assert!(client.live(replacement));
    assert!(client.live(live));
    assert!(matches!(
        client.close()?,
        Some(Progress::Lost {
            cause: LossCause::Closed,
            ..
        })
    ));
    for original in [replacement, live] {
        assert!(matches!(
            client.next_event(),
            Some(Progress::Completed {
                operation,
                outcome: Outcome::Local {
                    reason: Reason::Closed,
                    submission: Submission::Unsent,
                },
                ..
            }) if operation == original
        ));
    }
    assert!(client.is_idle());
    Ok(())
}

struct ManualClock(AtomicU64);

impl RuntimeClock for ManualClock {
    fn sample(&self) -> Result<ClockSample, ProtocolError> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, ProtocolError> {
        SystemClock.subscribe()
    }
}

#[test]
fn earliest_expired_request_is_settled_before_earlier_admissions() -> Result<(), Failure> {
    let clock = Arc::new(ManualClock(AtomicU64::new(10)));
    let mut instance = Instance::new();
    let mut client = Client::new(&mut instance, source(clock.clone()), Limits::default())?;
    let unbounded = client.iterate(FILTER, None)?;
    assert_eq!(client.next_deadline(), None);
    let later = client.iterate(FILTER, 30)?;
    let earlier = client.iterate(FILTER, 20)?;
    assert_eq!(client.next_deadline(), Some(20));
    clock.0.store(40, Ordering::Relaxed);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for (expected, next) in [(earlier, Some(30)), (later, None)] {
                assert!(matches!(
                    client.drive(None).await?,
                    Progress::Completed {
                        operation,
                        epoch: None,
                        outcome: Outcome::Local {
                            reason: Reason::Deadline,
                            submission: Submission::Unsent,
                        },
                        ..
                    } if operation == expected
                ));
                assert_eq!(client.next_deadline(), next);
            }
            assert!(client.live(unbounded));
            assert_eq!(client.cancel(unbounded)?, Cancel::Unsent);
            assert!(matches!(client.next_event(), Some(Progress::Completed { operation, .. }) if operation == unbounded));
            assert!(client.is_idle());
            Ok(())
        })
}

#[test]
fn never_expiring_c_hello_without_caller_deadline_remains_cancellable() -> Result<(), Failure> {
    let clock = Arc::new(ManualClock(AtomicU64::new(10)));
    let mut instance = Instance::new();
    let mut client = Client::new(&mut instance, source(clock.clone()), Limits::default())?;
    let mut scratch = [0; HELLO.len()];
    let mut add = HelloAdd::start(
        &mut client,
        HELLO,
        &mut scratch,
        hello_options(clock.sample()?.now),
    )?;
    assert_eq!(add.retirement_deadline(), None);
    clock.0.store(9_000_000_000, Ordering::Relaxed);
    assert_eq!(add.cancel()?, Some(Cancel::Unsent));
    let until = add
        .retirement_deadline()
        .ok_or("missing cancellation bound")?;
    assert_eq!(add.cancel()?, Some(Cancel::Unsent));
    assert_eq!(add.retirement_deadline(), Some(until));
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        assert!(matches!(add.drive(None).await?, AddProgress::Native(Progress::Completed { .. })));
        assert!(matches!(add.drive(None).await?, AddProgress::Finished(ref done) if matches!(done.outcome,
            AddOutcome::Interrupted { reason: Some(ProtocolError::Cancelled), actual: Outcome::Local { reason: Reason::Cancelled, submission: Submission::Unsent }})));
        Ok::<_, Failure>(())
    })?;
    drop(add);
    assert!(client.is_idle());
    Ok(())
}

#[derive(Default)]
struct FaultClock(AtomicBool);

impl RuntimeClock for FaultClock {
    fn sample(&self) -> Result<ClockSample, ProtocolError> {
        if self.0.load(Ordering::Relaxed) {
            return Err(ProtocolError::Unavailable);
        }
        SystemClock.sample()
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, ProtocolError> {
        SystemClock.subscribe()
    }
}

#[test]
fn cancelling_after_hello_source_loss_preserves_original_result() -> Result<(), Failure> {
    let clock = Arc::new(FaultClock::default());
    let mut instance = Instance::new();
    let mut client = Client::new(&mut instance, source(clock.clone()), Limits::default())?;
    let mut scratch = [0; HELLO.len()];
    let mut add = HelloAdd::start(
        &mut client,
        HELLO,
        &mut scratch,
        hello_options(clock.sample()?.now),
    )?;
    let scan = add.scan();
    clock.0.store(true, Ordering::Relaxed);
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        assert!(matches!(add.drive(None).await?, AddProgress::Native(Progress::Lost { .. })));
        assert_eq!(add.cancel()?, None);
        assert!(matches!(add.drive(None).await?, AddProgress::Native(Progress::Completed { operation, .. }) if operation == scan));
        assert!(matches!(add.drive(None).await?, AddProgress::Finished(ref done) if matches!(done.outcome,
            AddOutcome::Interrupted { reason: None, actual: Outcome::Local { reason: Reason::Lost, submission: Submission::Unsent }})));
        Ok::<_, Failure>(())
    })
}

#[test]
fn admission_clock_fault_retains_loss_with_or_without_live_rows() -> Result<(), Failure> {
    for count in [0, 3] {
        let clock = Arc::new(FaultClock::default());
        let expires = clock.sample()?.now.as_micros() + 5_000_000;
        let mut instance = Instance::new();
        let mut client = Client::new(&mut instance, source(clock.clone()), Limits::default())?;
        let mut originals = Vec::new();
        for _ in 0..count {
            originals.push(client.iterate(FILTER, expires)?);
        }
        clock.0.store(true, Ordering::Relaxed);
        assert!(matches!(
            client.iterate(FILTER, expires),
            Err(Error::Protocol(ProtocolError::Unavailable))
        ));
        for original in originals {
            assert!(matches!(
                client.next_event(),
                Some(Progress::Completed {
                    epoch: None,
                    operation,
                    outcome: Outcome::Local {
                        reason: Reason::Lost,
                        submission: Submission::Unsent,
                    },
                    ..
                }) if operation == original
            ));
        }
        assert!(matches!(
            client.next_event(),
            Some(Progress::Lost {
                epoch: None,
                cause: LossCause::Clock(ProtocolError::Unavailable),
                monitor_retained: false,
            })
        ));
        assert!(client.is_idle());
    }
    Ok(())
}
