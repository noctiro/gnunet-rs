use super::*;
use crate::test_support::Idle;
use gnunet_gns::{Instance, Limits, Policy, RecordType, ZoneKey};
use gnunet_gnsrecord::ZoneKeyType;
use std::{future::poll_fn, task::Waker, time::Duration};

mod durability;
mod lifecycle;

#[test]
fn checkpoint_wakes_only_queries_covered_by_the_confirmed_cut() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut manager = Manager::new(&mut instance, Idle, Limits::default())?;
    let request = Lookup {
        zone: ZoneKey::new(ZoneKeyType::Edkey, [7; 32]),
        name: "host",
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 1,
    };
    let now = AbsoluteTime::from_micros(0);
    let until = AbsoluteTime::from_micros(60_000_000);
    let bounds = Bounds::new(until, Instant::now() + Duration::from_secs(60))?;
    let later = manager.lookup(request, bounds, now)?;
    let earlier = manager.lookup(request, bounds, now)?;
    for (query, revision) in [(later, 20), (earlier, 10)] {
        manager.queries.await_checkpoint(
            query,
            CheckpointWait {
                revision,
                resume: Resume::CachePut,
            },
        )?;
    }
    manager
        .queries
        .schedule_checkpoint_waiters(WakeCutoff::Through(10));
    if manager.queries.next_preparation() != Some(earlier)
        || manager.queries.next_preparation().is_some()
    {
        return Err(Error::Conflict);
    }
    manager.cancel(later)?;
    if manager.queries.next_preparation() != Some(later) {
        return Err(Error::Conflict);
    }
    manager.queries.schedule_checkpoint_waiters(WakeCutoff::All);
    if manager.queries.next_preparation().is_some() {
        return Err(Error::Conflict);
    }
    Ok(())
}

#[test]
fn native_alarm_wakes_for_an_earlier_admission() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let mut instance = Instance::new();
            let mut manager = Manager::new(&mut instance, Idle, Limits::default())?;
            let request = Lookup {
                zone: ZoneKey::new(ZoneKeyType::Edkey, [7; 32]),
                name: "host",
                record_type: RecordType::A,
                policy: Policy::LocalOnly,
                recursion_limit: 1,
            };
            let now = AbsoluteTime::from_micros(0);
            let until = AbsoluteTime::from_micros(60_000_000);
            let later = Instant::now() + Duration::from_secs(60);
            let first = manager.lookup(request, Bounds::new(until, later)?, now)?;
            assert!(
                manager
                    .poll_native_guard(&mut Context::from_waker(Waker::noop()))?
                    .is_none()
            );

            let earlier = Instant::now() + Duration::from_millis(100);
            let second = manager.lookup(request, Bounds::new(until, earlier)?, now)?;
            let watchdog = Instant::now() + Duration::from_secs(5);
            let event = tokio::time::timeout_at(
                watchdog,
                poll_fn(|cx| match manager.poll_native_guard(cx) {
                    Ok(None) => Poll::Pending,
                    Ok(Some(event)) => Poll::Ready(Ok(event)),
                    Err(error) => Poll::Ready(Err(error)),
                }),
            )
            .await??;
            assert!(
                Instant::now() < watchdog,
                "the query alarm must wake the poll"
            );
            assert!(matches!(event, Event::Expired { query } if query == second));
            assert_eq!(
                manager.take_result(second)?,
                Some(Err(Failure::Fault(Error::Timeout)))
            );
            assert_eq!(manager.next_native_deadline(), Some(later));
            assert_eq!(manager.take_result(first)?, None);
            Ok(())
        })
}
