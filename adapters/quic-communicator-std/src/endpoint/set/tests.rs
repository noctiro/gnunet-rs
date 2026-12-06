use super::*;
use crate::{Bindings, Fault, Profile, route::Listener};
use gnunet_service_runtime::network::{
    IpFamilies,
    listener_socket::{BindAddress, udp},
};
use std::{
    future::{Future, poll_fn},
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    time::Duration,
};

#[test]
fn communicator_dials_from_inferred_and_selected_native_sockets()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let wildcard = BindPlan::Available {
                port: 0,
                families: IpFamilies::Both,
            };
            let requested = [
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
            ];
            let required = Bindings::try_from_addresses(requested)?;
            // Choose the second socket in each family by its original :0 request.
            let selected = required
                .clone()
                .with_dial_source(requested[1])?
                .with_dial_source(requested[3])?;
            let limits = Limits {
                connections: 2,
                ..Limits::default()
            };
            for profile in [Profile::Raw, Profile::Http3] {
                let bind = |plan, hard| {
                    Endpoints::bind(
                        plan,
                        Tls::fresh(profile, vec!["gnunet".into()])?,
                        limits,
                        hard,
                        &SocketPolicy::default(),
                    )
                    .map_err(|error| Box::<dyn std::error::Error>::from(Fault::from(error)))
                };
                let mut ambiguous = bind(
                    required.clone().into(),
                    Instant::now() + Duration::from_secs(5),
                )?;
                let actual: [SocketAddr; 4] = ambiguous.local_addresses().try_into()?;
                for remote in [actual[1], actual[2]] {
                    let mut admitted = false;
                    assert!(matches!(
                        ambiguous.dial(remote, |_| {
                            admitted = true;
                            Ok(())
                        }),
                        Err(Failure::Protocol(Error::Conflict)),
                    ));
                    assert!(!admitted);
                }
                assert!(ambiguous.close().handles_dropped);

                for (plan, sources) in [
                    (wildcard.clone(), [0, 1]),
                    (selected.clone().into(), [1, 3]),
                ] {
                    let hard = Instant::now() + Duration::from_secs(5);
                    let plan_len = plan.len();
                    let server = bind(wildcard.clone(), hard)?;
                    let client = bind(plan, hard)?;
                    assert_eq!(client.local_addresses().len(), plan_len);
                    verify_dials(client, server, sources, profile, hard).await?;
                }
            }
            Ok(())
        })
}

async fn verify_dials(
    mut client: Endpoints,
    mut server: Endpoints,
    sources: [usize; 2],
    profile: Profile,
    hard: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    let bindings: [SocketAddr; 2] = server.local_addresses().try_into()?;
    let mut established = Vec::new();
    for ((index, source), bound) in sources.into_iter().enumerate().zip(bindings) {
        let local = loopback(bound);
        let client_address = loopback(client.local_addresses()[source]);
        let mut outgoing = client.dial(local, |_| Ok(())).map_err(Fault::from)?;
        let mut incoming = None;
        let result = tokio::time::timeout_at(
            hard,
            poll_fn(|cx| {
                let progress = client.poll_drivers(cx).map_err(Fault::from)?
                    | server.poll_drivers(cx).map_err(Fault::from)?;
                if incoming.is_none()
                    && let Poll::Ready(result) = server.poll_accept(cx, |_| Ok(()))
                {
                    incoming = Some(result.map_err(Fault::from)?);
                }
                if progress {
                    cx.waker().wake_by_ref();
                }
                Pin::new(&mut outgoing.connecting)
                    .poll(cx)
                    .map_err(Fault::Connection)
            }),
        )
        .await?;
        let connection = result.map_err(|error| format!("{profile:?} {local}: {error:?}"))?;
        let mut incoming = incoming.ok_or("the listener did not admit the dial")?;
        assert_eq!(incoming.route.owner().index(), index);
        assert_eq!(outgoing.route.owner().index(), source);
        assert_eq!(connection.remote_address(), local);
        let accepted = tokio::time::timeout_at(
            hard,
            poll_fn(|cx| {
                let progress = client.poll_drivers(cx).map_err(Fault::from)?
                    | server.poll_drivers(cx).map_err(Fault::from)?;
                if progress {
                    cx.waker().wake_by_ref();
                }
                Pin::new(&mut incoming.connecting)
                    .poll(cx)
                    .map_err(Fault::Connection)
            }),
        )
        .await??;
        assert_eq!(accepted.remote_address(), client_address);
        assert_eq!(incoming.route.address(), client_address);
        // Keep both native families connected simultaneously before teardown.
        established.push((outgoing.driver, incoming.driver, connection, accepted));
    }
    for (outgoing, incoming, _client, _server) in established {
        assert!(client.cancel_driver(&outgoing).map_err(Fault::from)?);
        assert!(server.cancel_driver(&incoming).map_err(Fault::from)?);
        client.release_driver(&outgoing).map_err(Fault::from)?;
        server.release_driver(&incoming).map_err(Fault::from)?;
    }
    assert!(client.close().handles_dropped);
    assert!(server.close().handles_dropped);
    Ok(())
}

fn loopback(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(address) => SocketAddr::from((Ipv4Addr::LOCALHOST, address.port())),
        SocketAddr::V6(address) => SocketAddr::from((Ipv6Addr::LOCALHOST, address.port())),
    }
}

#[test]
fn a_link_local_route_needs_its_own_unambiguous_listener() -> Result<(), Box<dyn std::error::Error>>
{
    let listeners = [
        (0_u8, Listener::test_route("[::]:2086".parse()?)),
        (1, Listener::test_route("[fe80::1%7]:2086".parse()?)),
        (2, Listener::test_route("[fe80::1%8]:2086".parse()?)),
        (3, Listener::test_route("[fe80::1%7]:2087".parse()?)),
    ];
    let mut sources = ByDialClass::<DialSource>::default();
    for (owner, listener) in listeners {
        let class = DialClass::for_address(listener.address());
        sources[class].record(EndpointId::at(usize::from(owner))?, false);
    }
    let select = |sources: &ByDialClass<DialSource>, address| {
        sources.route(
            address,
            |owner| {
                let (ordinal, listener) = listeners[owner.index()];
                ConnectionRoute::test_route(ordinal, listener, address)
            },
            listeners
                .into_iter()
                .map(|(owner, listener)| ConnectionRoute::test_route(owner, listener, address)),
        )
    };
    let unscoped = "[fe80::2]:2086".parse()?;
    let same_link = "[fe80::2%7]:2086".parse()?;
    let other_link = "[fe80::2%8]:2086".parse()?;
    assert_eq!(select(&sources, unscoped), Err(Error::Conflict));
    assert_eq!(select(&sources, same_link), Err(Error::Conflict));

    sources[DialClass::V6LinkLocal].record(EndpointId::at(3)?, true);
    assert_eq!(
        select(&sources, "[2001:db8::2]:2086".parse()?)?
            .owner()
            .index(),
        0
    );
    let route = select(&sources, unscoped)?;
    assert_eq!(route.owner().index(), 3);
    assert_eq!(route.address(), same_link);
    assert_eq!(route.label(), unscoped);
    assert_eq!(select(&sources, same_link)?, route);
    let route = select(&sources, other_link)?;
    assert_eq!(route.owner().index(), 2);
    assert_eq!(route.address(), other_link);
    assert_eq!(
        select(&sources, "[fe80::2%9]:2086".parse()?),
        Err(Error::InvalidInput)
    );
    Ok(())
}

#[test]
fn one_admitted_connection_can_bind_two_required_families() -> Result<(), Box<dyn std::error::Error>>
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _current = runtime.enter();
    let bound = Endpoints::bind(
        Bindings::try_from_addresses([
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ])?
        .into(),
        Tls::fresh(Profile::Raw, vec!["gnunet".into()])?,
        Limits {
            connections: 1,
            ..Limits::default()
        },
        Instant::now() + Duration::from_secs(2),
        &SocketPolicy::default(),
    )
    .map_err(Fault::from)?;
    let mut addresses = bound.local_addresses().iter().copied();
    assert!(
        addresses
            .next()
            .is_some_and(|address| address.is_ipv4() && address.port() != 0)
    );
    assert!(
        addresses
            .next()
            .is_some_and(|address| address.is_ipv6() && address.port() != 0)
    );
    assert!(addresses.next().is_none());
    assert!(bound.close().handles_dropped);
    Ok(())
}

#[test]
fn wildcard_does_not_hide_bind_failure() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _current = runtime.enter();
    let policy = SocketPolicy::default();
    for address in [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()] {
        let (_occupied, bound) = udp(BindAddress::new(SocketAddr::new(address, 0))?, &policy)?;
        let port = bound.address().port();
        assert!(matches!(
            Endpoints::bind(
                BindPlan::Available {
                    port,
                    families: IpFamilies::Both,
                },
                Tls::fresh(Profile::Raw, vec!["gnunet".into()])?,
                Limits::default(),
                Instant::now() + Duration::from_secs(2),
                &policy,
            ),
            Err(Failure::Io(_)),
        ));
        if address.is_ipv6() {
            // The first (IPv4) bind must be released when the IPv6 bind fails.
            udp(
                BindAddress::new(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?,
                &policy,
            )?;
        }
    }
    Ok(())
}
