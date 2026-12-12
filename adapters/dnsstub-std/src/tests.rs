use std::sync::Arc;

#[test]
fn reservations_keep_original_sockets_until_the_last_lease_closes()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{DnsStub, Family, HostError};
    use gnunet_types::Error;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    let mut stub = DnsStub::<2, 64, 1>::start(2, 64)?;
    let lease = stub.reserve_sockets(Family::V4)?;
    let other = DnsStub::<2, 64, 1>::start(2, 64)?;
    assert!(lease.belongs_to(&stub));
    assert!(!lease.belongs_to(&other));
    assert!(matches!(
        stub.reserve_sockets(Family::V4),
        Err(HostError::Core(Error::Conflict))
    ));
    let sockets: Vec<_> = lease
        .sockets
        .iter()
        .map(|entry| Arc::downgrade(&entry._socket))
        .collect();
    assert_eq!(sockets.len(), 2);
    let retained = lease.try_clone()?;
    assert_eq!(retained.endpoints().len(), sockets.len());
    stub.stop();
    assert!(!lease.belongs_to(&stub));
    drop(lease);
    for (socket, (_, address)) in sockets.iter().zip(retained.endpoints()) {
        assert_eq!(
            socket
                .upgrade()
                .ok_or("lease lost its socket")?
                .local_addr()?,
            address
        );
    }
    drop(retained);
    assert!(sockets.iter().all(|socket| socket.upgrade().is_none()));
    Ok(())
}

#[test]
fn cancellation_retains_the_socket_until_drop_or_callback_stop()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{DnsStub, Event, Family, Flow};
    use std::net::Ipv4Addr;
    use tokio::net::UdpSocket;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for stop in [false, true] {
                let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let mut stub = DnsStub::<1, 64, 1>::start(1, 64)?;
                stub.add_dns_sa(server.local_addr()?)?;
                let request = stub.resolve(b"drop")?.request;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                stub.drive(Some(deadline), |event, _| match event {
                    Event::Sent { result: Ok(_), .. } => Flow::Return,
                    _ => Flow::Continue,
                })
                .await?;
                let mut query = [0; 4];
                tokio::time::timeout_at(deadline, server.recv(&mut query)).await??;
                assert_eq!(&query, b"drop");
                let socket = Arc::downgrade(
                    &stub
                        .caches
                        .at(0, Family::V4)
                        .ok_or("missing socket")?
                        .socket,
                );
                stub.resolve_cancel(request)?;
                assert!(socket.upgrade().is_some());
                if stop {
                    let reuse = stub.resolve(b"reuse")?;
                    let mut stopped = false;
                    stub.drive(Some(deadline), |event, context| {
                        if let Event::Sent {
                            request, result, ..
                        } = event
                        {
                            assert_eq!(request, reuse.request);
                            assert!(result.is_ok());
                            assert!(socket.upgrade().is_some());
                            context.stop();
                            assert!(socket.upgrade().is_none());
                            stopped = true;
                            Flow::Return
                        } else {
                            Flow::Continue
                        }
                    })
                    .await?;
                    assert!(stopped);
                }
                drop(stub);
                assert!(socket.upgrade().is_none());
            }
            Ok(())
        })
}

#[test]
fn heap_tables_keep_the_native_owner_independent_of_capacity() -> Result<(), gnunet_types::Error> {
    use super::DnsStub;
    use gnunet_types::Error;

    type Small = DnsStub<1, 16, 1>;
    type Resolver = DnsStub<128, 271, 128>;
    if size_of::<Small>() != size_of::<Resolver>() {
        return Err(Error::Conflict);
    }
    let stub = Resolver::start(3, 512)?;
    if stub.slot_count() != 3 || stub.cached_socket_count() != 0 || stub.datagrams.maximum() != 512
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

#[test]
fn injected_receive_failure_reopens_only_its_generation_and_rejects_old_result()
-> Result<(), Box<dyn std::error::Error>> {
    use super::{DnsStub, Event, Family, Flow, HostError};
    use gnunet_types::{Duration, Error};
    use std::{
        io,
        net::{Ipv4Addr, Ipv6Addr},
        time::Duration as StdDuration,
    };
    use tokio::{net::UdpSocket, time::Instant};
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let four = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let six = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await?;
            let mut h = DnsStub::<1, 32, 4>::start(1, 64)?;
            h.add_dns_sa(four.local_addr()?)?;
            h.add_dns_sa(six.local_addr()?)?;
            h.set_retry(Duration(0))?;
            let request = h.resolve(b"reopen")?.request;
            for _ in 0..2 {
                let mut sent = false;
                h.drive(
                    Some(Instant::now() + StdDuration::from_secs(1)),
                    |event, _| {
                        if let Event::Sent { result, .. } = event {
                            assert!(result.is_ok());
                            sent = true;
                            Flow::Return
                        } else {
                            Flow::Continue
                        }
                    },
                )
                .await?;
                assert!(sent);
            }
            let old6 = h.cached_socket(0, Family::V6).ok_or("no v6 cache")?;
            let old4 = h.cached_socket(0, Family::V4).ok_or("no v4 cache")?;
            let original = &h.caches.get(old6.0).ok_or("missing IPv6 socket")?.socket;
            assert!(socket2::SockRef::from(original.as_ref()).only_v6()?);
            let original = Arc::downgrade(original);
            let mut isolated = 0;
            h.receive_failed(
                old6.0,
                io::Error::from(io::ErrorKind::ConnectionRefused),
                &mut |event, ctx| {
                    if let Event::ReceiveRejected { socket, error } = event {
                        assert_eq!(socket, old6.0);
                        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
                        isolated += 1;
                    }
                    assert_eq!(ctx.cached_socket_count(), 2);
                    Flow::Return
                },
            )?;
            assert_eq!(isolated, 1);
            assert!(original.upgrade().is_some());
            assert_eq!(h.cached_socket(0, Family::V6), Some(old6));
            assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
            assert!(h.owns_request(request));
            let mut failed = 0;
            // Inject only the receive syscall error seam, never pretend an OS
            // receive actually returned this error. Both caches above are real.
            h.receive_failed(
                old6.0,
                io::Error::from(io::ErrorKind::ConnectionReset),
                &mut |event, ctx| {
                    if let Event::ReceiveFailed { socket, error } = event {
                        assert_eq!(socket, old6.0);
                        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                        failed += 1;
                    }
                    assert_eq!(ctx.cached_socket_count(), 1);
                    Flow::Return
                },
            )?;
            assert_eq!(failed, 1);
            assert_eq!(h.cached_socket(0, Family::V6), None);
            assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
            assert!(h.owns_request(request));
            assert!(original.upgrade().is_none());
            let mut seen = None;
            h.drive(
                Some(Instant::now() + StdDuration::from_secs(1)),
                |event, _| {
                    if let Event::Sent { socket, result, .. } = event {
                        assert!(result.is_ok());
                        seen = Some(socket);
                        Flow::Return
                    } else {
                        Flow::Continue
                    }
                },
            )
            .await?;
            let new = h
                .cached_socket(0, Family::V6)
                .ok_or("v6 was not reopened")?;
            assert_eq!(seen, Some(new.0));
            assert_eq!(new.0.generation(), old6.0.generation() + 1);
            assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
            let stale = h.receive_failed(
                old6.0,
                io::Error::from(io::ErrorKind::ConnectionReset),
                &mut |_, _| {
                    failed += 1;
                    Flow::Return
                },
            );
            assert!(matches!(
                stale,
                Err(HostError::Core(Error::StaleGeneration))
            ));
            assert_eq!(failed, 1);
            assert_eq!(h.cached_socket(0, Family::V6), Some(new));
            assert_eq!(h.cached_socket(0, Family::V4), Some(old4));
            let ipv6 = Arc::downgrade(&h.caches.get(new.0).ok_or("missing IPv6 socket")?.socket);
            let ipv4 = Arc::downgrade(&h.caches.get(old4.0).ok_or("missing IPv4 socket")?.socket);
            h.stop();
            assert!(ipv6.upgrade().is_none());
            assert!(ipv4.upgrade().is_none());
            Ok::<(), Box<dyn std::error::Error>>(())
        })
}
