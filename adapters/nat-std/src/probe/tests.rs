use super::*;
use gnunet_config::Configuration;
use gnunet_service_runtime::clock::{ClockSample, ClockSubscription};
use gnunet_types::AbsoluteTime;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::Instant;

struct Clock(AtomicU64);
impl RuntimeClock for Clock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }
    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        Err(Fault::Unsupported)
    }
}

#[test]
fn silent_and_early_failed_servers_leave_the_last_attempt_its_budget()
-> Result<(), Box<dyn std::error::Error>> {
    let mut config = Configuration::default();
    config.set_value(b"nat", b"STUN_SERVERS", Some(b"one two three"))?;
    let servers = Servers::read(&config)?.ok_or(Fault::NotFound)?;
    let clock = Clock(AtomicU64::new(0));
    let hard = Instant::now() + Duration::from_secs(60);
    let parent = Bounds::from_targets(AbsoluteTime::from_micros(90), hard)?;
    let mut configured = attempts(&servers, &clock, parent);

    let (host, _, first) = configured.next().ok_or(Fault::NotReady)??;
    assert_eq!(host, b"one");
    assert_eq!(first.expires(), 30);
    clock.0.store(first.expires(), Ordering::Relaxed);
    assert!(matches!(
        first.check(&clock),
        Err(crate::deadline::BoundsError::Deadline)
    ));
    let (host, _, second) = configured.next().ok_or(Fault::NotReady)??;
    assert_eq!(host, b"two");
    assert_eq!(second.expires(), 60);
    assert!(first.hard() < second.hard());

    // The second server fails early. The last inherits the full remaining
    // 55 microseconds, without extending either of the original targets.
    clock.0.store(35, Ordering::Relaxed);
    let (host, _, last) = configured.next().ok_or(Fault::NotReady)??;
    assert_eq!(host, b"three");
    assert_eq!(last.expires(), parent.expires());
    assert!(second.hard() < last.hard());
    assert_eq!(last.hard(), parent.hard());
    assert!(configured.next().is_none());
    clock.0.store(parent.expires(), Ordering::Relaxed);
    assert!(matches!(
        attempts(&servers, &clock, parent).next(),
        Some(Err(Error::Protocol(Fault::Deadline)))
    ));
    Ok(())
}
