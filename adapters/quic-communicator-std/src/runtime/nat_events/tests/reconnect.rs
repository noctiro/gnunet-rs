use super::*;
use crate::endpoint::Endpoints;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const LISTENER_IPS: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

fn poll_peers(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    peer: &mut Endpoints,
    cx: &mut Context<'_>,
) -> Result<(), TestError> {
    let mut activity = peer.poll_drivers(cx).map_err(Fault::from)?;
    if let Poll::Ready(result) = runtime.poll(cx, None, &mut |_| {}) {
        match result? {
            Progress::Activity => activity = true,
            progress => return Err(format!("unexpected runtime state: {progress:?}").into()),
        }
    }
    if activity {
        cx.waker().wake_by_ref();
    }
    Ok(())
}

async fn reconnect(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    services: Services,
    mut tx: Stream,
    mut service: Stream,
) -> Result<(), TestError> {
    let register = read_frame(&mut service).await?;
    let natwire::Request::Register {
        section, addresses, ..
    } = natwire::Request::decode(&register, nat::native_profile()?)?
    else {
        return Err("NAT did not receive REGISTER".into());
    };
    assert_eq!(section, b"communicator-quic\0");
    let bound = runtime.local_addresses()?.to_vec();
    assert_eq!(addresses.len(), LISTENER_IPS.len());
    assert!(bound.iter().map(|address| address.ip()).eq(LISTENER_IPS));
    assert!(bound.iter().all(|address| address.port() != 0));
    assert!(
        addresses
            .iter()
            .map(|raw| raw.address().socket_addr())
            .eq(bound.iter().copied().map(Some))
    );
    let old = runtime
        .nat
        .as_ref()
        .and_then(Observer::active)
        .ok_or("missing NAT")?
        .session();
    let local = bound
        .iter()
        .copied()
        .find(SocketAddr::is_ipv6)
        .ok_or("IPv6 listener missing")?;
    let epoch = runtime.epoch();
    let identity = gnunet_pils::Service::<2048>::new(
        gnunet_pils::MasterKey::from_seed([7; 32]),
        gnunet_pils::Profile::Reference029,
        runtime.clock.sample()?.now.as_micros(),
        gnunet_pils::HelloLimits {
            maximum_input_bytes: 2048,
            maximum_address_bytes: 1024,
            maximum_addresses: 8,
        },
    )?;
    let (mut pils, _) = services.pils.accept().await?;
    pils.write_all(identity.announcement()).await?;
    let socket: SocketAddr = "192.0.2.20:2086".parse()?;
    let ipv6: SocketAddr = "[2001:db8::20]:2086".parse()?;
    // Equal addresses are distinct claims on the same physical registration.
    for _ in 0..2 {
        address_change(&mut service, socket, 1).await?;
    }
    address_change(&mut service, ipv6, 1).await?;
    while !runtime.is_ready() || runtime.advertisements.iter().filter(|a| a.written).count() != 3 {
        runtime.drive(None, |_| {}).await?;
    }
    let mut ids = Vec::new();
    for expected in [socket, socket, ipv6] {
        let frame = read_frame(&mut tx).await?;
        let Request::AddAddress { id, address, .. } = Request::decode(&frame)? else {
            return Err("expected original address".into());
        };
        assert_eq!(Address::decode(address)?.socket(), expected);
        ids.push(id);
    }
    assert_ne!(ids[0], ids[1]);
    let mut peer = Endpoints::bind(
        Bindings::try_from(SocketAddr::new(local.ip(), 0))?.into(),
        Tls::fresh(Profile::Raw, vec!["gnunet".into()])?,
        runtime.limits.backend,
        runtime.hard,
        &Default::default(),
    )
    .map_err(Fault::from)?;
    let mut attempt = peer
        .dial(local, |_| Ok(()))
        .map_err(Fault::from)?
        .connecting;
    let connection = poll_fn(|cx| {
        poll_peers(runtime, &mut peer, cx)?;
        Pin::new(&mut attempt).poll(cx).map_err(TestError::from)
    })
    .await?;
    let driver = poll_fn(|cx| {
        poll_peers(runtime, &mut peer, cx)?;
        match runtime.rows.values().find(|r| r.link().is_some()) {
            Some(row) => Poll::Ready(Ok::<_, TestError>(row.driver.clone())),
            None => Poll::Pending,
        }
    })
    .await?;

    // Stop driving TRANSPORT until NAT observes EOF with a completely full FIFO.
    for _ in 0..runtime.limits.output_frames {
        runtime
            .ipc
            .enqueue(Request::DeleteAddress(0), ipc::Role::Control, runtime.hard)
            .map_err(Fault::from)?;
    }
    drop(service);
    poll_fn(|cx| {
        let mut ended = false;
        let progress =
            runtime.poll_nat(cx, runtime.clock.sample()?.now.as_micros(), &mut |event| {
                if let Event::NatEnded(end) = event {
                    assert_eq!(end.source.session, old);
                    assert_eq!(end.addresses.len(), 3);
                    ended = true;
                }
            })?;
        if ended {
            return Poll::Ready(Ok::<_, Fault>(()));
        }
        if progress {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await?;
    poll_fn(|cx| {
        assert!(!runtime.poll_nat(cx, runtime.clock.sample()?.now.as_micros(), &mut |_| {})?);
        assert_eq!(runtime.advertisements.len(), 3);
        Poll::Ready(Ok::<_, Fault>(()))
    })
    .await?;
    while !runtime
        .nat
        .as_ref()
        .and_then(Observer::active)
        .is_some_and(|n| {
            n.session() != old
                && matches!(n.registered_submission(), nat::Submission::Written { .. })
        })
        || !runtime.ipc.announcements_written()
    {
        runtime.drive(None, |_| {}).await?;
    }
    let (mut new_service, _) = services.nat.accept().await?;
    assert_eq!(read_frame(&mut new_service).await?, register);
    for _ in 0..runtime.limits.output_frames {
        assert_eq!(
            Request::decode(&read_frame(&mut tx).await?)?,
            Request::DeleteAddress(0)
        );
    }
    for id in ids.iter().rev() {
        assert_eq!(
            Request::decode(&read_frame(&mut tx).await?)?,
            Request::DeleteAddress(*id)
        );
    }
    address_change(&mut new_service, ipv6, 1).await?;
    while !runtime.advertisements.iter().any(|a| a.written) {
        runtime.drive(None, |_| {}).await?;
    }
    let frame = read_frame(&mut tx).await?;
    let Request::AddAddress { id, address, .. } = Request::decode(&frame)? else {
        return Err("expected new NAT claim".into());
    };
    assert_eq!(Address::decode(address)?.socket(), ipv6);
    assert!(!ids.contains(&id));
    assert!(runtime.is_ready());
    assert_eq!(runtime.local_addresses()?, bound);
    assert_eq!(runtime.epoch(), epoch);
    assert!(connection.close_reason().is_none());

    // The same QUIC connection now supplies the raw communicator PID, which
    // must arrive on the original driver after both NAT registrations.
    let remote = [13; 32];
    let raw_instance = gnunet_transport_quic::Instance::new();
    let mut loan = Some(gnunet_transport_quic::frame::Slot::lazy());
    let mut link = raw::Link::adopt(
        &connection,
        &raw_instance,
        runtime.mono()?,
        &mut loan,
        gnunet_transport_quic::raw::Options {
            local: remote,
            role: Role::Initiator {
                expected: *identity.identity().public_key().as_bytes(),
            },
            until: MonoInstant(micros(runtime.limits.lifetime)?),
            max_frame: runtime.limits.raw_body,
        },
    )
    .map_err(Fault::from)?;
    poll_fn(|cx| {
        poll_peers(runtime, &mut peer, cx)?;
        if !matches!(
            link.poll(cx, runtime.mono()?).map_err(Fault::from)?,
            application::Step::Pending
        ) {
            cx.waker().wake_by_ref();
        }
        if let Some(row) = runtime.rows.values().find(|r| r.peer() == Some(remote)) {
            assert_eq!(row.driver, driver);
            Poll::Ready(Ok::<_, TestError>(()))
        } else {
            Poll::Pending
        }
    })
    .await?;

    // Cancel a later backoff without allocating a third registration.
    drop(new_service);
    while runtime.nat.as_ref().and_then(Observer::retry_at).is_none() {
        runtime.drive(None, |_| {}).await?;
    }
    runtime.begin_close(|_| {});
    assert!(runtime.nat.is_none());
    assert_eq!(runtime.drive(None, |_| {}).await?, Progress::Stopped);
    Ok(())
}

#[test]
fn nat_restart_withdraws_old_claims_and_preserves_native_quic_traffic() -> Result<(), TestError> {
    let binds = Bindings::try_from_addresses(LISTENER_IPS.map(|ip| SocketAddr::new(ip, 0)))?;
    runtime()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), run_case(binds, reconnect)).await?
    })
}

#[test]
fn port_and_runtime_deadlines_cannot_reopen_a_nat_registration() {
    use gnunet_client_host::{ConnectError, resolution::PortError};
    use std::io::ErrorKind::TimedOut;

    assert!(retryable(&nat::Cause::Io(TimedOut.into())));
    let port = PortError::mark(TimedOut.into());
    assert!(!retryable(&nat::Cause::Ports(ConnectError::Io(port))));
    assert!(retryable(&nat::Cause::WriteDeadline));
    assert!(!retryable(&nat::Cause::Deadline));
}
