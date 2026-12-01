use super::*;
use std::{
    convert::identity,
    sync::Arc,
    task::{Wake, Waker},
    time::Duration,
};
use tokio::{sync::Notify, time::timeout};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Row {
    key: u64,
    hard: Instant,
}

impl Key for u64 {
    fn serial(self) -> u64 {
        self
    }
}

impl Record for Row {
    type Key = u64;

    fn key(&self) -> Self::Key {
        self.key
    }

    fn armed_until(&self) -> Option<Instant> {
        Some(self.hard)
    }
}

#[derive(Default)]
struct AlarmSignal(Notify);

impl Wake for AlarmSignal {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check the native alarm wakes this waiter without any provider activity"
)]
fn registers_earlier_deadline_before_suspending() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let mut ledger = Ledger::new(2)?;
            let signal = Arc::new(AlarmSignal::default());
            let waker = Waker::from(signal.clone());
            let mut cx = Context::from_waker(&waker);
            let late = Instant::now() + Duration::from_secs(30);
            ledger.sync([1].into_iter(), identity, |key| Ok(Row { key, hard: late }))?;
            assert_eq!(ledger.poll_due(&mut cx), None);

            let early = Instant::now() + Duration::from_millis(20);
            ledger.sync([1, 2].into_iter(), identity, |key| {
                Ok(Row { key, hard: early })
            })?;
            ledger.register_wake(&mut cx);
            let due = timeout(Duration::from_secs(2), async {
                loop {
                    signal.0.notified().await;
                    if let Some(due) = ledger.poll_due(&mut cx) {
                        return due;
                    }
                }
            })
            .await?;
            assert_eq!(due, 2);
            Ok(())
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check the actual timer targets after removing mixed equal deadlines"
)]
fn advances_the_alarm_after_the_last_equal_deadline_is_removed() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let mut ledger = Ledger::new(4)?;
            let mut cx = Context::from_waker(Waker::noop());
            let now = Instant::now();
            let late = now + Duration::from_secs(60);
            let early = now + Duration::from_secs(30);
            let next = now + Duration::from_secs(45);
            ledger.sync([1, 2, 3, 4].into_iter(), identity, |key| {
                let hard = match key {
                    1 => late,
                    2 | 3 => early,
                    _ => next,
                };
                Ok(Row { key, hard })
            })?;
            let alarm = |ledger: &Ledger<Row>| ledger.wake.alarm.0.as_ref().map(|a| a.deadline());
            ledger.register_wake(&mut cx);
            assert_eq!(alarm(&ledger), Some(early));
            for (key, expected) in [(2, early), (3, next), (4, late)] {
                ledger.remove(key);
                ledger.register_wake(&mut cx);
                assert_eq!(alarm(&ledger), Some(expected));
            }
            Ok(())
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check stable capture and serial expiry when deadline order differs"
)]
fn retains_original_bounds_and_drains_due_work_in_serial_order() -> TestResult {
    let now = Instant::now();
    let earlier = now
        .checked_sub(Duration::from_millis(2))
        .ok_or(Fault::Overflow)?;
    let earliest = now
        .checked_sub(Duration::from_millis(4))
        .ok_or(Fault::Overflow)?;
    let mut ledger = Ledger::new(3)?;
    ledger.sync([1, 2, 3].into_iter(), identity, |key| {
        let hard = match key {
            1 => now,
            2 => earliest,
            _ => earlier,
        };
        Ok(Row { key, hard })
    })?;

    // An interior key retired and a new key reused its capacity. Only the
    // appended key may capture the current anchor.
    ledger.sync([1, 3, 4].into_iter(), identity, |key| {
        if key != 4 {
            return Err(Fault::Conflict.into());
        }
        Ok(Row { key, hard: now })
    })?;
    assert_eq!(ledger.get(3)?.hard, earlier);
    assert!(ledger.get(2).is_err());

    let mut cx = Context::from_waker(Waker::noop());
    for key in [1, 3, 4] {
        assert_eq!(ledger.poll_due(&mut cx), Some(key));
        ledger.remove(key);
    }
    assert_eq!(ledger.poll_due(&mut cx), None);
    Ok(())
}
