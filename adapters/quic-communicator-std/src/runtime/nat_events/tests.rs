mod reconnect;

use super::*;
use crate::{
    Profile,
    frame_pool::FramePool,
    ipc::tests::{Directory, TestError, runtime},
};
use gnunet_service_runtime::{
    clock::SystemClock,
    local::{Listener, Stream},
    network::IpFamilies,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn preflight_distinguishes_portable_listeners_from_scoped_only() -> Result<(), TestError> {
    let scoped = "[fe80::1%7]:2086".parse::<SocketAddr>()?;
    let wildcard = "[::]:0".parse::<SocketAddr>()?;
    for (addresses, expected) in [(&[scoped][..], false), (&[scoped, wildcard][..], true)] {
        let plan = BindPlan::from(Bindings::try_from_addresses(addresses.iter().copied())?);
        assert_eq!(plan.has_portable_listener(), expected);
    }
    assert!(BindPlan::from(Bindings::try_from(wildcard)?).has_portable_listener());
    for families in [IpFamilies::V4, IpFamilies::V6, IpFamilies::Both] {
        assert!(BindPlan::Available { port: 0, families }.has_portable_listener());
    }
    Ok(())
}

#[test]
fn nat_registration_uses_only_portable_bound_addresses() -> Result<(), TestError> {
    let v4 = "0.0.0.0:2086".parse()?;
    let scoped = "[fe80::1%7]:2086".parse()?;
    let v6 = "[::1]:2086".parse()?;
    let v4_second = "127.0.0.1:2087".parse()?;

    assert!(RegistrationBindings::new(&[scoped])?.is_none());
    assert!(PortableEndpoint::new(v4).is_err());

    let registered = RegistrationBindings::new(&[v4, scoped, v6, v4_second])?
        .ok_or("expected portable registration bindings")?;
    assert_eq!(registered.addresses.as_ref(), &[v4, v6, v4_second]);

    // Mappings can use a different address and port than the local listener.
    let v4_mapping = PortableEndpoint::new("192.0.2.10:2088".parse()?)?;
    let v6_mapping = PortableEndpoint::new("[2001:db8::1]:2088".parse()?)?;
    assert!(registered.accepts(v4_mapping));
    assert!(registered.accepts(v6_mapping));

    let v4_only = RegistrationBindings::new(&[v4, scoped])?.ok_or("missing IPv4 binding")?;
    assert!(v4_only.accepts(v4_mapping));
    assert!(!v4_only.accepts(v6_mapping));
    let v6_only = RegistrationBindings::new(&[v6])?.ok_or("missing IPv6 binding")?;
    assert!(!v6_only.accepts(v4_mapping));
    assert!(v6_only.accepts(v6_mapping));
    Ok(())
}

async fn read_frame(stream: &mut Stream) -> Result<Vec<u8>, TestError> {
    let len = stream.read_u16().await?;
    if len < 4 {
        return Err("short frame".into());
    }
    let mut frame = vec![0; usize::from(len)];
    frame[..2].copy_from_slice(&len.to_be_bytes());
    stream.read_exact(&mut frame[2..]).await?;
    Ok(frame)
}

async fn address_change(
    stream: &mut Stream,
    socket: SocketAddr,
    change: i32,
) -> Result<(), TestError> {
    let profile = nat::native_profile()?;
    let mut raw = [0; 28];
    let n = natwire::Address::from(socket).encode(profile, &mut raw)?;
    let response = natwire::Response::AddressChange {
        add_remove: change,
        class: natwire::AddressClass::GLOBAL,
        address: natwire::RawAddress::decode(&raw[..n], profile)?,
    };
    let mut bytes = vec![0; response.encoded_len(profile)?];
    response.encode(profile, &mut bytes)?;
    stream.write_all(&bytes).await?;
    Ok(())
}

struct Services {
    transport: Listener,
    pils: Listener,
    nat: Listener,
}

async fn run_case(
    bindings: Bindings,
    case: impl AsyncFnOnce(
        &mut Runtime<'_, '_, '_, '_, '_>,
        Services,
        Stream,
        Stream,
    ) -> Result<(), TestError>,
) -> Result<(), TestError> {
    let dir = Directory::new()?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = |name| EndpointSource::unix_with_clock(dir.socket(name), clock.clone());
    let services = Services {
        transport: Listener::bind(dir.socket("transport"))?,
        pils: Listener::bind(dir.socket("pils"))?,
        nat: Listener::bind(dir.socket("nat"))?,
    };
    let limits = Limits {
        output_frames: 4,
        backend: endpoint::Limits {
            connections: 1,
            ..Default::default()
        },
        ..Default::default()
    };
    FramePool::new(Profile::Raw, limits, 65536)?
        .run(
            Sources {
                transport: source("transport"),
                pils: source("pils"),
                nat: Some(Nat {
                    source: source("nat"),
                    profiles: nat::Profiles::same(nat::native_profile()?),
                    addresses: 4,
                }),
            },
            bindings.into(),
            Tls::fresh(Profile::Raw, vec!["gnunet".into()])?,
            Default::default(),
            async |runtime| {
                while !runtime.register_written
                    || !runtime
                        .nat
                        .as_ref()
                        .and_then(Observer::active)
                        .is_some_and(|nat| {
                            matches!(nat.registered_submission(), nat::Submission::Written { .. })
                        })
                {
                    runtime.drive(None, |_| {}).await?;
                }
                let (mut tx, _) = services.transport.accept().await?;
                let (service, _) = services.nat.accept().await?;
                assert!(matches!(
                    Request::decode(&read_frame(&mut tx).await?)?,
                    Request::Register { .. }
                ));
                case(runtime, services, tx, service).await
            },
        )
        .await
}

async fn removal(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    _services: Services,
    mut tx: Stream,
    mut service: Stream,
) -> Result<(), TestError> {
    let first = "192.0.2.10:2086".parse()?;
    let second = "192.0.2.11:2086".parse()?;
    address_change(&mut service, first, 1).await?;
    while !runtime.advertisements.iter().any(|a| a.written) {
        runtime.drive(None, |_| {}).await?;
    }
    let Request::AddAddress { id: original, .. } = Request::decode(&read_frame(&mut tx).await?)?
    else {
        return Err("first NAT address was not published".into());
    };

    for _ in 0..runtime.limits.output_frames {
        runtime
            .ipc
            .enqueue(Request::DeleteAddress(0), ipc::Role::Control, runtime.hard)
            .map_err(Fault::from)?;
    }
    address_change(&mut service, first, 0).await?;
    address_change(&mut service, second, 1).await?;
    poll_fn(|cx| {
        let progress =
            runtime.poll_nat(cx, runtime.clock.sample()?.now.as_micros(), &mut |_| {})?;
        if runtime
            .nat
            .as_ref()
            .and_then(Observer::active)
            .ok_or(Protocol::Closed)?
            .notification()?
            .is_some()
        {
            return Poll::Ready(Ok::<_, Fault>(()));
        }
        if progress {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await?;
    assert!(
        !runtime
            .ipc
            .room_request(Request::DeleteAddress(original))
            .map_err(Fault::from)?
    );

    while !runtime.advertisements.iter().any(|a| {
        a.endpoint
            .is_some_and(|endpoint| endpoint.address() == second)
            && a.written
    }) {
        runtime.drive(None, |_| {}).await?;
    }
    for _ in 0..runtime.limits.output_frames {
        assert_eq!(
            Request::decode(&read_frame(&mut tx).await?)?,
            Request::DeleteAddress(0)
        );
    }
    assert_eq!(
        Request::decode(&read_frame(&mut tx).await?)?,
        Request::DeleteAddress(original)
    );
    let Request::AddAddress { id, .. } = Request::decode(&read_frame(&mut tx).await?)? else {
        return Err("next NAT address was not published after withdrawal".into());
    };
    assert_ne!(id, original);
    assert_eq!(runtime.advertisements.len(), 1);
    // The official callback treats only GNUNET_YES as an addition.
    address_change(&mut service, second, -1).await?;
    while !runtime.advertisements.is_empty() || !runtime.ipc.announcements_written() {
        runtime.drive(None, |_| {}).await?;
    }
    assert_eq!(
        Request::decode(&read_frame(&mut tx).await?)?,
        Request::DeleteAddress(id)
    );
    Ok(())
}

#[test]
fn retries_the_original_nat_withdrawal_after_transport_backpressure() -> Result<(), TestError> {
    let binds = SocketAddr::from(([127, 0, 0, 1], 0)).try_into()?;
    runtime()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), run_case(binds, removal)).await?
    })
}

async fn scoped_claim(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    _services: Services,
    mut tx: Stream,
    mut service: Stream,
) -> Result<(), TestError> {
    let scoped = "[fe80::1%7]:2086".parse()?;
    let portable = "[2001:db8::1]:2086".parse()?;
    address_change(&mut service, scoped, 1).await?;
    address_change(&mut service, portable, 1).await?;
    while !runtime.advertisements.iter().any(|claim| claim.written) {
        runtime.drive(None, |_| {}).await?;
    }
    assert_eq!(runtime.advertisements.len(), 2);
    let hidden = &runtime.advertisements[0];
    assert_eq!(hidden.endpoint, None);
    assert_eq!(hidden.wire, 0);
    let frame = read_frame(&mut tx).await?;
    let Request::AddAddress { id, address, .. } = Request::decode(&frame)? else {
        return Err("expected the portable claim to be published".into());
    };
    assert_eq!(Address::decode(address)?.socket(), portable);

    address_change(&mut service, scoped, 0).await?;
    address_change(&mut service, portable, 0).await?;
    while !runtime.advertisements.is_empty() || !runtime.ipc.announcements_written() {
        runtime.drive(None, |_| {}).await?;
    }
    assert_eq!(
        Request::decode(&read_frame(&mut tx).await?)?,
        Request::DeleteAddress(id)
    );
    Ok(())
}

#[test]
fn retires_scoped_nat_claims_without_advertising_them() -> Result<(), TestError> {
    let binds = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)).try_into()?;
    runtime()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), run_case(binds, scoped_claim)).await?
    })
}
