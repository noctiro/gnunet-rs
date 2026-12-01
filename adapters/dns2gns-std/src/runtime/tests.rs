use super::{Runtime, Task};
use crate::{BindOptions, Event, Limits, Ports, Progress, RequestError, StopReason};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use std::{
    future::poll_fn,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    task::{Context, Waker},
    time::Duration,
};
use tokio::net::UdpSocket;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert native request ownership and slot reuse after fallible socket setup"
)]
fn a_reused_slot_does_not_overtake_the_next_original_during_close()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
                let source = EndpointSource::unix_with_clock(Default::default(), clock.clone());
                let ipv4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
                let mut owner = Runtime::new(
                    BindOptions {
                        ipv4,
                        ipv6: SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0),
                    },
                    Ports {
                        gns: source.duplicate()?,
                        identity: source.duplicate()?,
                        vpn: source,
                        configuration: Arc::new(Default::default()),
                        clock,
                        upstream: ipv4.into(),
                    },
                    Limits {
                        requests: 2,
                        ..Limits::default()
                    },
                )?;
                let address = owner.report().bindings[0]
                    .local
                    .ok_or("the original IPv4 listener did not bind")?;
                let socket = UdpSocket::bind(ipv4).await?;
                let mut events = Vec::new();
                let mut observe = |event| events.push(event);

                for id in [[0, 1], [0, 2]] {
                    socket.send_to(&id, address).await?;
                    assert_eq!(
                        poll_fn(|cx| owner.receive(cx, &mut observe)).await,
                        Progress::Activity
                    );
                }
                socket.send_to(&[0, 3], address).await?;
                let mut cx = Context::from_waker(Waker::noop());
                assert!(owner.receive(&mut cx, &mut observe).is_pending());
                assert_eq!(owner.report().received, 2);
                assert_eq!(owner.report().active, 2);

                assert_eq!(
                    owner.poll_tasks(&mut cx, &mut observe, Task::poll),
                    Some(Progress::Activity)
                );
                assert_eq!(owner.report().active, 1);
                assert_eq!(
                    poll_fn(|cx| owner.receive(cx, &mut observe)).await,
                    Progress::Activity
                );
                assert_eq!(owner.report().active, 2);

                owner.begin_close();
                for expected in [Progress::Activity, Progress::Activity, Progress::Closed] {
                    assert_eq!(
                        poll_fn(|cx| owner.poll_close(cx, &mut observe)).await?,
                        expected
                    );
                }
                let [
                    Event::Request(first),
                    Event::Request(second),
                    Event::Request(third),
                    Event::Closed,
                ] = events.as_slice()
                else {
                    return Err("close did not report each original request exactly once".into());
                };
                assert_eq!(
                    [first.id, second.id, third.id],
                    [Some([0, 1]), Some([0, 2]), Some([0, 3])]
                );
                assert!(matches!(&first.error, Some(RequestError::Packet(_))));
                for canceled in [second, third] {
                    assert!(matches!(
                        &canceled.error,
                        Some(RequestError::Stopped(StopReason::Shutdown))
                    ));
                }
                let report = owner.into_report();
                assert!(report.quiescent);
                assert_eq!(
                    (
                        report.received,
                        report.failed,
                        report.active,
                        report.unresolved
                    ),
                    (3, 3, 0, 0)
                );
                Ok(())
            })
            .await?
        })
}
