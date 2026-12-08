//! Native scope fixtures use loopback payloads and synthetic receive metadata.
use super::*;
use crate::communicator::create_queue::Route;
use crate::discovery::{Configuration as Discovery, Interface, State};
use std::net::{Ipv6Addr, SocketAddrV6};

const FIRST: u32 = 7;
const SECOND: u32 = 8;
const PORT: u16 = 2086;
const LABEL: &[u8] = b"udp-[fe80::1]:2086";
const NOW: u64 = 100;

const fn address(host: u16, zone: u32) -> SocketAddr {
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, host),
        PORT,
        0,
        zone,
    ))
}

const fn interface(source: SocketAddr, index: u32) -> Interface {
    Interface {
        source,
        index,
        broadcast: None,
    }
}

const ROWS: [Interface; 2] = [
    interface(address(2, FIRST), FIRST),
    // Capture retains the actual raw sockaddr for signatures; the interface
    // index need not be duplicated in that address's scope field.
    interface(address(3, 0), SECOND),
];

async fn wildcard<'id>(
    local: &Identity,
    endpoints: usize,
) -> Result<(Communicator<'id>, TcpStream), Box<dyn std::error::Error>> {
    owner_on_with_endpoints(
        local,
        DatagramSocket::bind("[::]:0".parse()?, Default::default())?,
        endpoints,
    )
    .await
}

fn configure(owner: &mut Communicator<'_>) -> Test {
    owner.enable_discovery(Discovery {
        validation_lifetime: Duration::from_micros(100),
        ..Default::default()
    })?;
    owner.update_interfaces(&ROWS)?;
    Ok(())
}

async fn register(owner: &mut Communicator<'_>, service: &mut TcpStream) -> Test {
    drain(owner).await?;
    assert!(matches!(
        Request::decode(&read_frame(service).await?)?,
        Request::Register { .. }
    ));
    Ok(())
}

async fn inject(
    owner: &mut Communicator<'_>,
    source: SocketAddr,
    bytes: &[u8],
) -> Result<Receipt, Box<dyn std::error::Error>> {
    let receive = &mut owner.sockets.defaults_mut()[0];
    let bound = SocketAddr::from((Ipv6Addr::LOCALHOST, receive.local_address().port()));
    UdpSocket::bind("[::1]:0")
        .await?
        .send_to(bytes, bound)
        .await?;
    Ok(
        tokio::time::timeout(Duration::from_secs(1), receive.receive())
            .await??
            .with_fixture_source(source),
    )
}

async fn stage(
    owner: &mut Communicator<'_>,
    local: &Identity,
    remote: &Identity,
    journal: &mut Journal,
    zone: u32,
    now: u64,
) -> Test {
    let source = address(1, zone);
    let mut sender = State::new(Discovery::default(), 1)?;
    sender.update(&[interface(source, zone)], now)?;
    let announce = sender.packet(0, remote)?;
    let receipt = inject(owner, source, &announce).await?;
    assert!(matches!(
        owner.incoming(0, local, journal, receipt, now, &mut |_| Ok(1))?,
        Some(Activity::Discovered)
    ));
    Ok(())
}

fn take(owner: &mut Communicator<'_>, now: u64) -> Result<DiscoveryValidation, Error> {
    owner
        .begin_discovery_validation(now)?
        .ok_or(Error::NotReady)
}

fn route(owner: &Communicator<'_>, peer: PeerId, label: &[u8], now: u64) -> Result<Route, Error> {
    owner.queue_route(peer, crate::address::QueueDestination::parse(label)?, now)
}

async fn open_queue(
    owner: &mut Communicator<'_>,
    service: &mut TcpStream,
    peer: PeerId,
    zone: u32,
    now: u64,
) -> Result<u32, Box<dyn std::error::Error>> {
    let target = crate::address::QueueDestination::parse(LABEL);
    owner.create_queue([9; 4], peer, target, now, &mut |endpoint| {
        assert_eq!(endpoint, address(1, zone));
        Ok(1)
    })?;
    drain(owner).await?;
    let setup = read_frame(service).await?;
    let Request::QueueSetup(queue, advertised) = Request::decode(&setup)? else {
        return Err("expected a scoped queue's setup".into());
    };
    assert_eq!(advertised, LABEL);
    assert_eq!(
        Request::decode(&read_frame(service).await?)?,
        Request::Created([9; 4], true)
    );
    Ok(queue.id)
}

async fn withdrawn(
    owner: &mut Communicator<'_>,
    service: &mut TcpStream,
    peer: PeerId,
    qid: u32,
) -> Test {
    assert!(matches!(owner.maintenance()?, Some(Activity::Retired)));
    drain(owner).await?;
    assert_eq!(
        Request::decode(&read_frame(service).await?)?,
        Request::QueueDown(qid, peer)
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn matching_full_write_authorizes_only_its_peer_and_port_until_original_expiry() -> Test {
    let scratch = Scratch::new()?;
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let (mut owner, mut service) = wildcard(&local, 2).await?;
    register(&mut owner, &mut service).await?;
    configure(&mut owner)?;
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
    stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW).await?;
    assert!(matches!(
        route(&owner, peer, LABEL, NOW),
        Err(Error::NotReady)
    ));
    let token = take(&mut owner, NOW + 1)?;
    assert_eq!(token.hint().source, address(1, FIRST));
    assert!(owner.discovery_validation_current(&token));
    assert!(matches!(
        route(&owner, peer, LABEL, NOW + 1),
        Err(Error::NotReady)
    ));
    let deadline = token.expires_at();
    owner.complete_discovery_validation(token, NOW + 2);
    assert!(matches!(
        route(&owner, [8; 32], LABEL, NOW + 2),
        Err(Error::NotReady)
    ));
    assert!(matches!(
        route(&owner, peer, b"udp-[fe80::1]:2087", NOW + 2),
        Err(Error::NotReady)
    ));
    let qid = open_queue(&mut owner, &mut service, peer, FIRST, NOW + 2).await?;

    stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW + 3).await?;
    let duplicate = take(&mut owner, NOW + 3)?;
    owner.complete_discovery_validation(duplicate, NOW + 3);
    owner.advance_liveness(deadline - 1)?;
    assert!(matches!(
        route(&owner, peer, LABEL, deadline - 1),
        Ok(Route::Existing { live: true })
    ));
    owner.advance_liveness(deadline)?;
    assert!(matches!(
        route(&owner, peer, LABEL, deadline),
        Ok(Route::Existing { live: false })
    ));
    withdrawn(&mut owner, &mut service, peer, qid).await?;
    assert!(matches!(
        route(&owner, peer, LABEL, deadline),
        Err(Error::NotReady)
    ));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unchanged_snapshot_retains_token_but_snapshot_replacement_and_source_loss_revoke_it()
-> Test {
    let scratch = Scratch::new()?;
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let (mut owner, mut service) = wildcard(&local, 2).await?;
    register(&mut owner, &mut service).await?;
    configure(&mut owner)?;
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
    stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW).await?;
    let old = take(&mut owner, NOW)?;
    owner.update_interfaces(&[ROWS[1], ROWS[0]])?;
    assert!(owner.discovery_validation_current(&old));
    owner.update_interfaces(&ROWS[1..])?;
    assert!(!owner.discovery_validation_current(&old));

    stage(&mut owner, &local, &remote, &mut journal, SECOND, NOW + 1).await?;
    let current = take(&mut owner, NOW + 1)?;
    owner.complete_discovery_validation(old, NOW + 1);
    assert!(owner.discovery_validation_current(&current));
    assert!(matches!(
        route(&owner, peer, LABEL, NOW + 1),
        Err(Error::NotReady)
    ));
    owner.retire_discovery_routes();
    assert!(!owner.discovery_validation_current(&current));
    owner.complete_discovery_validation(current, NOW + 2);
    assert!(matches!(
        route(&owner, peer, LABEL, NOW + 2),
        Err(Error::NotReady)
    ));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn two_zones_withdraw_the_original_qid_even_with_no_room_for_the_conflict() -> Test {
    for capacity in [1, 2] {
        let scratch = Scratch::new()?;
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let peer = remote.peer();
        let (mut owner, mut service) = wildcard(&local, capacity).await?;
        register(&mut owner, &mut service).await?;
        configure(&mut owner)?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW).await?;
        let first = take(&mut owner, NOW)?;
        let deadline = first.expires_at();
        owner.complete_discovery_validation(first, NOW);
        let qid = open_queue(&mut owner, &mut service, peer, FIRST, NOW).await?;

        stage(&mut owner, &local, &remote, &mut journal, SECOND, NOW + 10).await?;
        let second = take(&mut owner, NOW + 10)?;
        assert!(matches!(
            route(&owner, peer, LABEL, NOW + 10),
            Ok(Route::Existing { live: true })
        ));
        owner.complete_discovery_validation(second, NOW + 10);
        assert!(matches!(
            route(&owner, peer, LABEL, NOW + 10),
            Ok(Route::Existing { live: false })
        ));
        withdrawn(&mut owner, &mut service, peer, qid).await?;
        assert!(matches!(
            route(&owner, peer, LABEL, NOW + 10),
            Err(Error::Conflict | Error::NotReady)
        ));
        owner.advance_liveness(deadline)?;
        if capacity == 2 {
            assert!(
                matches!(route(&owner, peer, LABEL, deadline), Ok(Route::New { target, .. }) if target.address() == address(1, SECOND))
            );
        } else {
            assert!(matches!(
                route(&owner, peer, LABEL, deadline),
                Err(Error::NotReady)
            ));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn revoked_lease_does_not_retire_the_replacement_in_its_slot() -> Test {
    let scratch = Scratch::new()?;
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let peer = remote.peer();
    let (mut owner, mut service) = wildcard(&local, 1).await?;
    register(&mut owner, &mut service).await?;
    configure(&mut owner)?;
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
    stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW).await?;
    let token = take(&mut owner, NOW)?;
    owner.complete_discovery_validation(token, NOW);
    let qid = open_queue(&mut owner, &mut service, peer, FIRST, NOW).await?;
    let slot = owner
        .endpoints
        .contact(peer, address(1, FIRST), Some(0))
        .ok_or(Error::Stale)?
        .0;
    owner.endpoints.mark_retiring(slot)?;
    withdrawn(&mut owner, &mut service, peer, qid).await?;

    let target = owner.sockets.defaults()[0].peer_target(address(4, FIRST))?;
    let EndpointAdmission::New(replacement) =
        owner.prepare_endpoint_on(peer, target, 0, NOW, &mut |_| Ok(1))?
    else {
        return Err("replacement must reuse the only slot".into());
    };
    owner.commit_endpoint(replacement)?;
    owner.retire_discovery_routes();
    assert!(
        owner.endpoints.get(slot).is_some_and(
            |endpoint| endpoint.target() == target.address() && !endpoint.is_retiring()
        )
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn authenticated_initial_supersedes_provisional_scope_without_an_expiry_lease() -> Test {
    for authenticated_zone in [FIRST, SECOND] {
        let scratch = Scratch::new()?;
        let local = Identity::from_seed([3; 32]);
        let remote = Identity::from_seed([5; 32]);
        let peer = remote.peer();
        let (mut owner, mut service) = wildcard(&local, 2).await?;
        register(&mut owner, &mut service).await?;
        configure(&mut owner)?;
        let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;
        stage(&mut owner, &local, &remote, &mut journal, FIRST, NOW).await?;
        let token = take(&mut owner, NOW)?;
        let deadline = token.expires_at();
        owner.complete_discovery_validation(token, NOW);
        open_queue(&mut owner, &mut service, peer, FIRST, NOW).await?;

        let source = address(1, authenticated_zone);
        let layout = owner.sockets.defaults()[0].layout();
        let mut sender = Sender::new(peer, local.peer(), layout, TxPolicy::default(), NOW)?;
        let packet = sender.initial(
            &remote,
            &frame(0, 5)?,
            10,
            NOW + 1,
            &mut Random(&Cell::new(false)),
        )?;
        let receipt = inject(&mut owner, source, packet.bytes()).await?;
        assert!(
            matches!(owner.incoming(0, &local, &mut journal, receipt, NOW + 1, &mut |_| Ok(1))?,
            Some(Activity::Incoming { peer: original, source: actual, boxed: false, .. }) if original == peer && actual == source)
        );
        assert_eq!(journal.latest(peer)?, Some(10));
        assert!(matches!(
            route(&owner, peer, LABEL, NOW + 1),
            Ok(Route::Existing { live: true })
        ));
        assert_eq!(
            owner
                .endpoints
                .contact(peer, address(1, FIRST), Some(0))
                .is_some_and(|(_, endpoint)| endpoint.is_retiring()),
            authenticated_zone != FIRST
        );
        owner.advance_liveness(deadline)?;
        assert!(
            owner
                .endpoints
                .contact(peer, source, Some(0))
                .is_some_and(|(_, endpoint)| !endpoint.is_retiring())
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn link_local_burst_is_refused_without_native_scan_or_peer_queue() -> Test {
    let scratch = Scratch::new()?;
    let local = Identity::from_seed([3; 32]);
    let peer = Identity::from_seed([5; 32]).peer();
    let instance = burst::Instance::new();
    let (mut owner, mut service) = wildcard(&local, 2).await?;
    let policy = burst::Policy::default();
    owner.enable_burst(
        &instance,
        Arc::new(gnunet_service_runtime::clock::SystemClock),
        policy,
    )?;
    register(&mut owner, &mut service).await?;
    let mut journal = Journal::open(&scratch.0, local.peer(), 2)?;

    let ip = b"fe80::1";
    let mut command = frame(1253, 45 + ip.len())?;
    command[4..36].copy_from_slice(&peer);
    command[36..44].copy_from_slice(&123_u64.to_be_bytes());
    command[44..44 + ip.len()].copy_from_slice(ip);
    service.write_all(&command).await?;
    while owner.io.frame().is_none() {
        poll_fn(|cx| owner.io.poll_read(cx)).await?;
    }
    assert!(matches!(
        owner.command(
            &local,
            &mut journal,
            NOW,
            &mut Random(&Cell::new(true)),
            &mut |_| Err(io::Error::other("must not classify"))
        )?,
        Some(Activity::Burst)
    ));
    let report = owner.take_burst_report().ok_or(Error::NotReady)?;
    assert!(matches!(
        report.outcome,
        burst::Outcome::NotStarted(Error::Unsupported)
    ));
    assert_eq!(report.scan().datagrams_written, 0);

    let probe = gnunet_nat_burst_host::wire::BurstMessage {
        peer,
        local_port: 0,
    }
    .to_bytes(policy.remote_order);
    let receipt = inject(&mut owner, address(1, FIRST), &probe).await?;
    assert!(matches!(
        owner.incoming(0, &local, &mut journal, receipt, NOW, &mut |_| Err(
            io::Error::other("must not classify")
        ))?,
        Some(Activity::Discarded(Error::Unsupported))
    ));
    assert_eq!(owner.endpoints(), 0);
    assert!(owner.effects.is_empty() && owner.io.frame().is_none() && owner.transport_attached());
    Ok(())
}
