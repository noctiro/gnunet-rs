#![expect(
    clippy::panic_in_result_fn,
    reason = "Verify gateway request and resolver ownership after native expiry"
)]

use super::{Gateway, GatewayLimits, GatewayProgress, requests::tests::query_input};
use crate::{
    FlowLimits, Limits, PacketSource, Server,
    core::{Engine, Instance, Limits as CoreLimits},
    packet_source::SourceEvent,
};
use gnunet_service_runtime::{
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock},
    credentials::UnixAccess,
    service::ServiceOptions,
};
use gnunet_types::Error as Fault;
use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;

const HARD_LIFETIME: Duration = Duration::from_millis(1);

struct DelayedClock {
    delay_next: AtomicBool,
    unavailable: bool,
}

impl RuntimeClock for DelayedClock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        if self.delay_next.swap(false, Ordering::Relaxed) {
            // Advance native time only after the gateway reaches the canonical sample.
            tokio::time::resume();
            std::thread::sleep(HARD_LIFETIME);
            if self.unavailable {
                return Err(Fault::NotReady);
            }
        }
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(1),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        Ok(Box::new(FixedSubscription))
    }
}

struct FixedSubscription;

impl ClockSubscription for FixedSubscription {
    fn poll_changed(
        &mut self,
        _cx: &mut Context<'_>,
        _observed_revision: u64,
    ) -> Poll<Result<ClockSample, Fault>> {
        Poll::Pending
    }
}

fn new_gateway<'id>(
    instance: &'id Instance,
    clock: Arc<DelayedClock>,
) -> Result<Gateway<'id>, crate::Error> {
    let server = Server::new(
        Engine::new(instance, CoreLimits::default())?,
        clock,
        Limits::default(),
        ServiceOptions::default(),
        UnixAccess::default(),
    )?;
    let packets = PacketSource::application_flows(FlowLimits::default())?;
    Gateway::new(
        server,
        packets,
        Ipv4Addr::LOCALHOST.into(),
        GatewayLimits {
            request_lifetime: HARD_LIFETIME,
            request_hard_lifetime: HARD_LIFETIME,
            ..GatewayLimits::default()
        },
    )
    .map_err(|rejected| rejected.error)
}

#[test]
fn native_input_hard_lifetime_includes_time_before_admission()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()?
        .block_on(async {
            let instance = Instance::new();
            let clock = Arc::new(DelayedClock {
                delay_next: AtomicBool::new(false),
                unavailable: false,
            });
            let mut gateway = new_gateway(&instance, clock)?;

            let expired = query_input()?;
            tokio::time::advance(HARD_LIFETIME).await;
            assert!(matches!(
                gateway.source_event(SourceEvent::Input(Ok(expired)), &mut |_| {})?,
                GatewayProgress::PacketDropped(Fault::Deadline)
            ));
            assert!(gateway.held_input.is_none());
            assert!(gateway.server.engine().requests().next().is_none());
            assert_eq!(gateway.report().resolver_queries, 0);

            let waiting = query_input()?;
            let original_deadline = waiting.received_at() + HARD_LIFETIME;
            tokio::time::advance(HARD_LIFETIME / 2).await;
            assert!(matches!(
                gateway.source_event(SourceEvent::Input(Ok(waiting)), &mut |_| {})?,
                GatewayProgress::Activity
            ));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(
                gateway.poll(&mut cx, &[], None, &mut |_| {}),
                Poll::Ready(Ok(GatewayProgress::Activity))
            ));
            assert_eq!(gateway.requests.next_hard(), Some(original_deadline));
            Ok(())
        })
}

#[test]
fn native_request_expiring_during_clock_sampling_never_reaches_dnsstub()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            for unavailable in [false, true] {
                tokio::time::pause();
                let instance = Instance::new();
                let clock = Arc::new(DelayedClock {
                    delay_next: AtomicBool::new(false),
                    unavailable,
                });
                let mut gateway = new_gateway(&instance, clock.clone())?;
                gateway.source_event(SourceEvent::Input(Ok(query_input()?)), &mut |_| {})?;
                let start = Instant::now();
                let mut cx = Context::from_waker(Waker::noop());
                assert!(matches!(
                    gateway.poll(&mut cx, &[], None, &mut |_| {}),
                    Poll::Ready(Ok(GatewayProgress::Activity))
                ));
                assert_eq!(gateway.server.engine().requests().count(), 1);

                clock.delay_next.store(true, Ordering::Relaxed);
                assert!(matches!(
                    gateway.poll(&mut cx, &[], None, &mut |_| {}),
                    Poll::Ready(Ok(GatewayProgress::Activity))
                ));
                assert!(Instant::now() >= start + HARD_LIFETIME);
                assert_eq!(gateway.report().resolver_queries, 0);
                assert!(gateway.server.engine().requests().next().is_none());
            }
            Ok(())
        })
}
