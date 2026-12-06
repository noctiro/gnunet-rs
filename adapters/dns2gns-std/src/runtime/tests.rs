use super::{ListenerId, ReplyRoute, Runtime, Task};
use crate::{
    BindOptions, Event, Limits, Ports, Progress, RequestError, RequestReport, StopReason,
    budget::{Budget, Lifetime},
    request::{Completion, Reply, ReplyPayload},
};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::clock::{Bounds, RuntimeClock, SystemClock};
use gnunet_types::AbsoluteTime;
use std::{
    future::{poll_fn, ready},
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6},
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::net::UdpSocket;
use tokio::time::{Instant, advance};

fn gateway(limits: Limits) -> Result<(Runtime, SocketAddrV4), Box<dyn std::error::Error>> {
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = EndpointSource::unix_with_clock(Default::default(), clock.clone());
    let ipv4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let owner = Runtime::new(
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
        limits,
    )?;
    Ok((owner, ipv4))
}

#[test]
fn ready_reply_is_sent_or_retired_from_the_original_listener()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                for closing in [false, true] {
                    let (mut owner, ipv4) = gateway(Limits::default())?;
                    let address = owner.report().bindings[0]
                        .local
                        .ok_or("the original IPv4 listener did not bind")?;
                    let client = UdpSocket::bind(ipv4).await?;
                    let id = [0x12, 0x34];
                    client.send_to(&id, address).await?;
                    let socket = owner.listeners[0].as_ref().ok_or("listener missing")?;
                    let mut bytes = [0; 16];
                    let (received, path) = poll_fn(|cx| socket.poll_recv(cx, &mut bytes)).await?;
                    assert_eq!(&bytes[..received], &id);

                    // A diagnostic field cannot redirect a native reply.
                    let mut report =
                        RequestReport::received(1, ListenerId::V6.index(), path.peer(), Some(id));
                    report.reply_bytes = id.len();
                    let clock = owner.routes.ports.clock.clone();
                    let until =
                        AbsoluteTime::from_micros(clock.sample()?.now.as_micros() + 60_000_000);
                    let lifetime = Lifetime::new(Bounds::from_targets(
                        until,
                        Instant::now() + Duration::from_secs(60),
                    )?);
                    let route = ReplyRoute::new(ListenerId::V4, path);
                    owner.tasks.reserve_entry()?.insert_scheduled(Task::new(
                        lifetime,
                        route,
                        |lifetime| {
                            let reply = match Budget::new(clock, lifetime) {
                                Ok(budget) => Some(Reply {
                                    payload: ReplyPayload::Packed(id.to_vec()),
                                    budget,
                                }),
                                Err(error) => {
                                    report.error = Some(error);
                                    None
                                }
                            };
                            ready(Completion { report, reply })
                        },
                    ));

                    let mut events = Vec::new();
                    let mut cx = Context::from_waker(Waker::noop());
                    assert_eq!(
                        owner.poll_tasks(&mut cx, &mut |event| events.push(event), Task::poll),
                        Some(Progress::Activity)
                    );
                    assert_eq!(owner.tasks.len(), 1);
                    assert!(events.is_empty());
                    assert!(owner.report().first_failure.is_none());
                    assert!(matches!(
                        client.try_recv_from(&mut bytes),
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                    ));
                    let mut observe = |event| events.push(event);
                    if closing {
                        owner.begin_close();
                        assert_eq!(
                            poll_fn(|cx| owner.poll_close(cx, &mut observe)).await?,
                            Progress::Activity
                        );
                        assert!(matches!(
                            client.try_recv_from(&mut bytes),
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock
                        ));
                    } else {
                        assert_eq!(
                            poll_fn(|cx| owner.poll(cx, &mut observe)).await?,
                            Progress::Activity
                        );
                        let (sent, from) = client.recv_from(&mut bytes).await?;
                        assert_eq!((&bytes[..sent], from), (id.as_slice(), address));
                    }

                    let [Event::Request(report)] = events.as_slice() else {
                        return Err("the original request must settle once".into());
                    };
                    assert_eq!(report.id, Some(id));
                    assert_eq!(report.peer, client.local_addr()?);
                    assert_eq!(report.reply_bytes, id.len());
                    assert_eq!(owner.tasks.len(), 0);
                    if closing {
                        assert_eq!(report.sent_bytes, None);
                        assert!(matches!(
                            report.error,
                            Some(RequestError::Stopped(StopReason::Shutdown))
                        ));
                        let failure = owner
                            .report()
                            .first_failure
                            .as_ref()
                            .ok_or("missing failure")?;
                        assert!(std::ptr::eq(&**report, &**failure));
                    } else {
                        assert_eq!(report.sent_bytes, Some(id.len()));
                        assert!(report.error.is_none());
                        assert!(owner.report().first_failure.is_none());
                    }
                }
                Ok(())
            })
            .await?
        })
}

#[test]
fn a_reused_slot_does_not_overtake_the_next_original_during_close()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(3), async {
                let (mut owner, ipv4) = gateway(Limits {
                    requests: 2,
                    ..Limits::default()
                })?;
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

#[test]
fn native_alarm_rearms_after_early_completion_and_slot_reuse()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()?
        .block_on(async {
            let (mut owner, ipv4) = gateway(Limits {
                request_lifetime: Duration::from_secs(60),
                requests: 2,
                ..Limits::default()
            })?;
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
                advance(Duration::from_secs(10)).await;
            }
            let before = owner
                .tasks
                .earliest()
                .ok_or("first request was not armed")?;
            let mut cx = Context::from_waker(Waker::noop());
            assert_eq!(owner.poll_native_guard(&mut cx, &mut observe), None);
            assert_eq!(
                owner.poll_tasks(&mut cx, &mut observe, Task::poll),
                Some(Progress::Activity)
            );
            let next = owner
                .tasks
                .earliest()
                .ok_or("second request was not armed")?;
            assert!(before < next);
            socket.send_to(&[0, 3], address).await?;
            assert_eq!(
                poll_fn(|cx| owner.receive(cx, &mut observe)).await,
                Progress::Activity
            );

            advance(before.saturating_duration_since(Instant::now())).await;
            assert_eq!(owner.poll_native_guard(&mut cx, &mut observe), None);
            assert_eq!(owner.report().active, 2);
            // No query work is polled here: only the rearmed owner wake can
            // retire the second request at its original native deadline.
            let expired = poll_fn(|cx| {
                owner
                    .poll_native_guard(cx, &mut observe)
                    .map_or(Poll::Pending, Poll::Ready)
            });
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(15), expired).await?,
                Progress::Activity
            );
            assert!(Instant::now() >= next);
            assert_eq!(owner.report().active, 1);
            assert_eq!(
                poll_fn(|cx| owner.poll_close(cx, &mut observe)).await?,
                Progress::Activity
            );
            assert_eq!(
                poll_fn(|cx| owner.poll_close(cx, &mut observe)).await?,
                Progress::Closed
            );

            let [
                Event::Request(first),
                Event::Request(second),
                Event::Request(third),
                Event::Closed,
            ] = events.as_slice()
            else {
                return Err("each original request must settle exactly once".into());
            };
            assert_eq!(
                [first.id, second.id, third.id],
                [Some([0, 1]), Some([0, 2]), Some([0, 3])]
            );
            assert!(matches!(&first.error, Some(RequestError::Packet(_))));
            assert!(matches!(
                &second.error,
                Some(RequestError::Stopped(StopReason::NativeDeadline))
            ));
            assert!(matches!(
                &third.error,
                Some(RequestError::Stopped(StopReason::Shutdown))
            ));
            assert_eq!(owner.report().active, 0);
            Ok(())
        })
}
