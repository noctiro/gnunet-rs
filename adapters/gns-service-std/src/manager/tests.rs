use super::*;
use crate::test_support::Idle;
use gnunet_gns::{Instance, Limits, Policy, RecordType, ZoneKey};
use gnunet_gnsrecord::ZoneKeyType;
use std::{future::poll_fn, task::Waker, time::Duration};

mod lifecycle;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check that a live timer wakes for the earlier original query without expiring its neighbor"
)]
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
