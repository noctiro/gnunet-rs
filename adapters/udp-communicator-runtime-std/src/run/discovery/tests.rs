use super::*;
use gnunet_service_runtime::clock::{AbsoluteTime, ClockSample, ClockSubscription, SystemClock};
use gnunet_types::Error as Fault;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::Waker,
};

#[test]
fn original_hint_deadline_caps_without_extending_the_write() -> Result<(), BoundsError> {
    let origin = Instant::now();
    let canonical = AbsoluteTime::from_micros(1_000_000);
    let bounds = Bounds::from_targets(canonical, (origin + Duration::from_secs(10)).into())?;
    let limited = bound_hint(bounds, origin, 5_000_000)?;
    assert_eq!(limited.hard().into_std(), origin + Duration::from_secs(5));
    assert_eq!(limited.expires(), canonical.as_micros());
    assert_eq!(
        bound_hint(bounds, origin, 12_000_000)?.hard(),
        bounds.hard()
    );
    assert!(matches!(
        bound_hint(bounds, origin, 0),
        Err(BoundsError::Deadline)
    ));
    Ok(())
}

struct Clock(AtomicU64);

impl RuntimeClock for Clock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        SystemClock.subscribe()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn canonical_application_expiry_retires_only_its_original_source() -> Result<(), Error> {
    let clock = Arc::new(Clock(AtomicU64::new(0)));
    // Expiry must happen before the connector tries to open any endpoint.
    let source = EndpointSource::unix_with_clock(PathBuf::new(), clock.clone());
    let mut lane = Lane::new(source)?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(lane.poll_native_guard(&mut cx).is_none());
    clock.0.store(60_000_000, Ordering::Relaxed);
    let event = lane.poll(&mut cx);
    let Poll::Ready(Ok(Step::Lost { report, cause })) = event else {
        return Err(Fault::Conflict.into());
    };
    assert!(!report.submitted);
    assert_eq!(
        cause.map(|error| error.kind()),
        Some(io::ErrorKind::TimedOut)
    );
    assert!(lane.poll(&mut cx).is_pending());
    lane.source.restart(CONNECT_BUDGET)?;
    assert!(lane.poll_native_guard(&mut cx).is_none());
    Ok(())
}
