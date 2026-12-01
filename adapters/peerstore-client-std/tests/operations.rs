//! Operation identity and terminal delivery without a native connection.

use gnunet_peerstore_client_host::{
    Cancel, Client, EndpointSource, Error, Filter, Instance, Limits, LossCause, Outcome, Progress,
    Reason, Submission,
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock, SystemClock},
};
use gnunet_types::Error as ProtocolError;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

type Failure = Box<dyn std::error::Error>;
const FILTER: Filter<'static> = Filter {
    peer: None,
    subsystem: Some(b"peerstore"),
    key: None,
};

fn source(clock: Arc<dyn RuntimeClock>) -> EndpointSource {
    EndpointSource::unix_with_clock("unused.sock".into(), clock)
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Asserts public operation identity, capacity, and preserved completion order"
)]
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert exact operation identities and deadlines after index eviction"
)]
fn earliest_expired_request_is_settled_before_earlier_admissions() -> Result<(), Failure> {
    let clock = Arc::new(ManualClock(AtomicU64::new(10)));
    let mut instance = Instance::new();
    let mut client = Client::new(&mut instance, source(clock.clone()), Limits::default())?;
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
            assert!(client.is_idle());
            Ok(())
        })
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "Asserts delivery of every original completion before the deferred clock fault"
)]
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
