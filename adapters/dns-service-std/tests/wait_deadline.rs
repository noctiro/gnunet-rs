//! Caller wait budgets are independent of logical clock coherence.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert the wait outcome without swallowing fixture setup errors"
)]

use gnunet_dns_service_host::{
    Error, Limits, Progress, Server,
    core::{Engine, Instance, Limits as CoreLimits},
};
use gnunet_service_runtime::{
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock},
    credentials::UnixAccess,
    service::ServiceOptions,
};
use gnunet_types::Error as Fault;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;

struct ClockState {
    adjusting: AtomicBool,
    revision: AtomicU64,
}

#[derive(Clone)]
struct AdjustingClock(Arc<ClockState>);

impl AdjustingClock {
    fn new() -> Self {
        Self(Arc::new(ClockState {
            adjusting: AtomicBool::new(true),
            revision: AtomicU64::new(0),
        }))
    }

    fn settle(&self) {
        self.0.adjusting.store(false, Ordering::Relaxed);
    }
}

impl RuntimeClock for AdjustingClock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        let revision = self.0.revision.load(Ordering::Relaxed);
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(revision),
            revision,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        Ok(Box::new(self.clone()))
    }
}

impl ClockSubscription for AdjustingClock {
    fn poll_changed(
        &mut self,
        _cx: &mut Context<'_>,
        observed_revision: u64,
    ) -> Poll<Result<ClockSample, Fault>> {
        if self.0.adjusting.load(Ordering::Relaxed) {
            self.0.revision.fetch_add(1, Ordering::Relaxed);
        }
        let sample = self.sample()?;
        if sample.revision == observed_revision {
            Poll::Pending
        } else {
            Poll::Ready(Ok(sample))
        }
    }
}

fn server<'id>(domain: &'id Instance, clock: &AdjustingClock) -> Result<Server<'id>, Error> {
    let engine = Engine::new(
        domain,
        CoreLimits {
            clients: 1,
            requests: 1,
            bytes: 64,
            payload_bytes: 64,
        },
    )?;
    Server::new(
        engine,
        Arc::new(clock.clone()),
        Limits {
            clients: 1,
            ..Limits::default()
        },
        ServiceOptions::default(),
        UnixAccess::default(),
    )
}

#[test]
fn server_wait_deadline_survives_clock_adjustments() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let domain = Instance::new();
            let clock = AdjustingClock::new();
            let mut server = server(&domain, &clock)?;
            let mut cx = Context::from_waker(Waker::noop());
            let future = Instant::now() + Duration::from_secs(60);
            let mut poll = |until| server.poll(&mut cx, &[], Some(until), &mut |_| {});

            assert!(poll(future).is_pending());
            assert!(matches!(
                poll(Instant::now()),
                Poll::Ready(Ok(Progress::WaitDeadline))
            ));
            clock.settle();
            assert!(poll(future).is_pending());
            Ok(())
        })
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[test]
fn gateway_wait_deadline_survives_clock_adjustments() -> Result<(), Box<dyn std::error::Error>> {
    use gnunet_dns_service_host::{
        FlowLimits, Gateway, GatewayLimits, GatewayProgress, PacketSource,
    };
    use std::net::Ipv4Addr;

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let domain = Instance::new();
            let clock = AdjustingClock::new();
            let server = server(&domain, &clock)?;
            let packets = PacketSource::application_flows(FlowLimits::default())?;
            let mut gateway = Gateway::new(
                server,
                packets,
                Ipv4Addr::LOCALHOST.into(),
                GatewayLimits::default(),
            )
            .map_err(|rejected| rejected.error)?;
            let mut cx = Context::from_waker(Waker::noop());
            let future = Instant::now() + Duration::from_secs(60);
            let mut poll = |until| gateway.poll(&mut cx, &[], Some(until), &mut |_| {});

            assert!(poll(future).is_pending());
            assert!(matches!(
                poll(Instant::now()),
                Poll::Ready(Ok(GatewayProgress::WaitDeadline))
            ));
            clock.settle();
            assert!(poll(future).is_pending());
            Ok(())
        })
}
