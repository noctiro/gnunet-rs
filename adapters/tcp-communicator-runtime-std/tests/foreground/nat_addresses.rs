//! NAT turnover on one registration while the TCP publication table is full.
use super::{Directory, Failure};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_nat_client_host as nat;
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    connection::Connection,
    local::{Listener, Stream},
    network::IpFamilies,
    network_change::{NetworkChanges, channel},
};
use gnunet_tcp_communicator_core::session::{Identity, KeyRing, Scope};
use gnunet_tcp_communicator_host::{Capacity, ManagerCapacity, ServiceConnections};
use gnunet_tcp_communicator_runtime::{
    Pool, Setup,
    addresses::{Event, Limits, Options, PublishedPool},
    listeners::Listeners,
    settings::Settings,
};
use std::{future::poll_fn, net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "../support/stream.rs"]
mod stream;

async fn change(stream: &mut Stream, address: SocketAddr, add_remove: i32) -> Result<(), Failure> {
    let profile = nat::native_profile()?;
    let mut raw = [0; 28];
    let len = nat::ipc::Address::from(address).encode(profile, &mut raw)?;
    let event = nat::ipc::Response::AddressChange {
        add_remove,
        class: nat::ipc::AddressClass::GLOBAL,
        address: nat::ipc::RawAddress::decode(&raw[..len], profile)?,
    };
    let mut frame = vec![0; event.encoded_len(profile)?];
    event.encode(profile, &mut frame)?;
    stream.write_all(&frame).await?;
    Ok(())
}

async fn until<T>(
    owner: &mut PublishedPool<'_, '_, '_>,
    changes: &mut NetworkChanges,
    mut accept: impl FnMut(Event<'_>) -> Option<T>,
) -> Result<T, Failure> {
    loop {
        let event = poll_fn(|cx| owner.poll(cx, changes)).await;
        match event {
            Event::Failed(error) | Event::ScanFailed(error) => return Err(error.into()),
            Event::Nat(nat::Progress::Ended(end)) => {
                return Err(format!("NAT ended: {end:?}").into());
            }
            event => {
                if let Some(value) = accept(event) {
                    return Ok(value);
                }
            }
        }
    }
}

async fn send_first(server: &Listener, first: SocketAddr) -> Result<Stream, Failure> {
    let (mut stream, _) = server.accept().await?;
    let size = stream.read_u16().await?;
    let mut frame = vec![0; usize::from(size)];
    frame
        .get_mut(..2)
        .ok_or("short REGISTER")?
        .copy_from_slice(&size.to_be_bytes());
    stream.read_exact(&mut frame[2..]).await?;
    assert!(matches!(
        nat::ipc::Request::decode(&frame, nat::native_profile()?)?,
        nat::ipc::Request::Register { protocol: 6, .. }
    ));
    change(&mut stream, first, 1).await?;
    Ok(stream)
}

fn published(wanted: SocketAddr) -> impl FnMut(Event<'_>) -> Option<u32> {
    move |event| match event {
        Event::AddQueued { address, id } if address == wanted => Some(id),
        _ => None,
    }
}

fn scanned(event: Event<'_>) -> Option<usize> {
    match event {
        Event::Scanned { candidates } => Some(candidates),
        _ => None,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn full_nat_table_allows_queued_withdrawal_on_same_registration() -> Result<(), Failure> {
    tokio::time::timeout(Duration::from_secs(5), turnover()).await?
}

async fn turnover() -> Result<(), Failure> {
    let dir = Directory::create("tn")?;
    let path = dir.0.join("n");
    let server = Listener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut config = Configuration::default();
    config.set_value(b"communicator-tcp", b"BINDTO", Some(b"127.0.0.1:0"))?;
    let settings = Settings::parse(&config)?;
    let listeners = Listeners::bind(&settings, Default::default())?;
    let (ps, _ps_peer) = stream::pair().await?;
    let (tr, _tr_peer) = stream::pair().await?;
    let keys = KeyRing::from_seed([42; 32]);
    let mut scope = Scope::new();
    let mut pool = Some(Pool::new(
        Setup {
            services: ServiceConnections {
                peerstore: Connection::from_tcp(ps),
                transport: Connection::from_tcp(tr),
            },
            identity: Identity::from_keys(&keys),
            scope: &mut scope,
            policy: settings.policy,
            ipc: Capacity {
                ipc_bytes: 65536,
                ipc_frames: 16,
                callbacks: 8,
            },
            capacity: ManagerCapacity {
                sessions: 1,
                pending_sends: 8,
                commands: 8,
            },
        },
        IpFamilies::Both,
    )?);
    let instance = nat::Instance::new();
    let mut owner = PublishedPool::try_adopt(
        &mut pool,
        &listeners,
        &instance,
        EndpointSource::unix_with_clock(path, clock.clone()),
        clock,
        Options {
            until: u64::MAX,
            send_timeout: Duration::from_secs(3),
            scan_interval: Duration::from_secs(30),
            freshness: Duration::from_secs(60),
            retirement: Duration::from_secs(3),
        },
        Limits {
            addresses: 2,
            claims: 3,
            ..Default::default()
        },
    )?;
    let (hint, mut changes) = channel();
    // An exact bind contributes a listener claim, not a wildcard scan candidate.
    assert_eq!(until(&mut owner, &mut changes, scanned).await?, 0);
    let first = "192.0.2.1:2086".parse()?;
    let second = "192.0.2.2:2086".parse()?;
    let (server, first_id) = tokio::join!(
        send_first(&server, first),
        until(&mut owner, &mut changes, published(first))
    );
    let (mut stream, first_id) = (server?, first_id?);
    let SocketAddr::V4(v4) = first else {
        return Err("expected an IPv4 address".into());
    };
    let mapped = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
    change(&mut stream, mapped, 1).await?;
    until(&mut owner, &mut changes, |event| match event {
        Event::Nat(nat::Progress::Notification { .. }) => Some(Ok(())),
        Event::NatAddressDeferred { address } if address == mapped || address == first => {
            Some(Err("the IPv4 and mapped IPv6 claims used separate rows"))
        }
        _ => None,
    })
    .await??;
    // Remove one claim. The mapped alias still owns the same publication.
    change(&mut stream, first, -1).await?;
    until(&mut owner, &mut changes, |event| match event {
        Event::Nat(nat::Progress::Notification { .. }) => Some(()),
        _ => None,
    })
    .await?;
    change(&mut stream, second, 1).await?;
    let deferred = until(&mut owner, &mut changes, |event| match event {
        Event::NatAddressDeferred { address } => Some(Ok(address)),
        Event::RemoveQueued { id } if id == first_id => Some(Err(
            "the first DEL withdrew an address with another live claim",
        )),
        Event::AddQueued { address, .. }
            if address == first || address == mapped || address == second =>
        {
            Some(Err(
                "an alias or deferred address created another publication",
            ))
        }
        _ => None,
    })
    .await??;
    assert_eq!(deferred, second);
    // Only 1 means ADD; other values remove the matched original allocation.
    change(&mut stream, mapped, -1).await?;
    let removed = until(&mut owner, &mut changes, |event| match event {
        Event::RemoveQueued { id } => Some(id),
        _ => None,
    })
    .await?;
    assert_eq!(removed, first_id);
    // The original ADD must be enough; the fixture does not send it a second time.
    assert_ne!(
        until(&mut owner, &mut changes, published(second)).await?,
        first_id
    );
    // The next periodic scan is outside this test's timeout. A route hint wakes
    // an immediate capture while the original registration remains open.
    hint.notify();
    assert_eq!(until(&mut owner, &mut changes, scanned).await?, 0);
    Ok(())
}
