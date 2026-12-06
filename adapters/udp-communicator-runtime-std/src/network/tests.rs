//! Atomic installation with synthetic addresses and a private loopback socket.
use super::*;
use crate::addresses::Addresses;
use gnunet_service_runtime::connection::Connection;
use gnunet_udp_communicator_host::{
    communicator::{Communicator, Configuration},
    discovery::{Configuration as DiscoveryConfiguration, Interface},
    driver::Capacity,
    socket::DatagramSocket,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::net::{TcpListener, TcpStream};

fn captured_address(address: SocketAddr, index: u32, netmask: Option<IpAddr>) -> InterfaceAddress {
    // The fixture carries original address facts without implying native availability.
    #[cfg(unix)]
    let state = interfaces::InterfaceState::UnixFlags(0);
    #[cfg(windows)]
    let state = interfaces::InterfaceState::Windows {
        flags: 0,
        oper_status: 0,
        access_type: 0,
        if_type: 0,
        dad_state: 0,
    };
    InterfaceAddress {
        name: Vec::new(),
        index,
        state,
        address,
        netmask,
    }
}

fn snapshot(indices: &[u8], state: interfaces::InterfaceState) -> Snapshot<'static> {
    static BOUND: [SocketAddr; 1] = [SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 2086)];
    let mut rows = Vec::new();
    let mut discovery = Vec::new();
    for &index in indices {
        let address = SocketAddr::from((Ipv4Addr::new(10, index, 0, 1), 2086));
        let mut row = captured_address(
            address,
            u32::from(index),
            Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
        );
        row.state = state;
        rows.push(row);
        discovery.push(Interface {
            source: address,
            index: u32::from(index),
            broadcast: Some(Ipv4Addr::new(10, index, 0, 255)),
        });
    }
    Snapshot {
        capture: Capture {
            rows,
            fresh_until: Instant::now() + SNAPSHOT_LIFETIME,
        },
        bound: &BOUND,
        discovery: Some(discovery),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn discovery_preflight_failure_preserves_all_preceding_snapshot_consumers()
-> Result<(), crate::Cause> {
    let socket = DatagramSocket::bind("127.0.0.1:0".parse()?, Default::default())?;
    let original_socket = socket.local_address();
    // Reuse the host's up/DAD facts; the two test prefixes stay synthetic.
    let state = interfaces::snapshot(Default::default())?
        .into_iter()
        .find(|row| row.address.ip() == original_socket.ip() && row.is_usable())
        .ok_or("missing usable IPv4 loopback interface")?
        .state;
    let transmit = Default::default();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (client, service) = tokio::join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    );
    let _service = service?;
    let mut comm = Communicator::new(
        Connection::from_tcp(client?),
        vec![socket],
        Configuration {
            local: gnunet_udp_communicator_core::Identity::from_seed([3; 32]).peer(),
            peers: 2,
            endpoints: 2,
            capacity: Capacity::default(),
            transmit,
        },
        100,
    )?;
    comm.enable_discovery(DiscoveryConfiguration {
        interfaces: 1,
        ..Default::default()
    })?;
    let mut addresses = Addresses::new(4, Duration::from_secs(30))?;
    let original = snapshot(&[1], state).install(&mut addresses, &mut comm)?;
    let fresh_until = original.fresh_until;
    let (change, changes) = gnunet_service_runtime::network_change::channel();
    let mut scanner = Scanner::with_capture(original, true, changes)?;
    let first = "10.1.0.2:2086".parse()?;
    let next = "10.2.0.2:2086".parse()?;
    // Address planning fits its independent capacity; discovery planning fails
    // later, after the address guard has already been constructed.
    if scanner
        .install(snapshot(&[2, 3], state), &mut addresses, &mut comm)
        .is_ok()
        || addresses.report().claims != 1
        || scanner
            .current
            .as_ref()
            .is_none_or(|capture| capture.rows[0].index != 1 || capture.fresh_until != fresh_until)
        || scanner.classify(first)? != 2
        || scanner.classify(next)? != 3
    {
        return Err("late discovery refusal partially replaced the snapshot".into());
    }
    // A change schedules a new capture, but does not renew or withdraw the
    // old publication snapshot. Discovery has its own stricter authority.
    change.notify();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(scanner.observe_change(&mut cx, &mut comm)?);
    assert!(!scanner.observe_change(&mut cx, &mut comm)?);
    assert!(
        scanner
            .refresh
            .next()
            .is_some_and(|target| target <= Instant::now())
    );
    assert_eq!(scanner.classify(first)?, 2);
    assert_eq!(addresses.report().claims, 1);
    // Refusing a later scan cannot extend the original native freshness bound.
    assert!(scanner.retire_expired_at(fresh_until, &mut addresses, &mut comm)?);
    assert!(!scanner.retire_expired_at(fresh_until, &mut addresses, &mut comm)?);
    if scanner.current.is_some() || addresses.report().claims != 0 || scanner.classify(first)? != 0
    {
        return Err("expired capture retained claims or LAN classification".into());
    }
    let mut late = snapshot(&[1], state);
    late.capture.fresh_until = Instant::now();
    if scanner.install(late, &mut addresses, &mut comm).is_ok()
        || scanner.current.is_some()
        || addresses.report().claims != 0
    {
        return Err("an expired replacement revived the retired capture".into());
    }
    scanner.install(snapshot(&[2], state), &mut addresses, &mut comm)?;
    if addresses.report().claims != 1
        || scanner
            .current
            .as_ref()
            .is_none_or(|capture| capture.rows[0].index != 2)
        || scanner.classify(first)? != 3
        || scanner.classify(next)? != 2
        || !comm
            .local_addresses()
            .any(|address| address == original_socket)
        || !comm.transport_attached()
        || comm.is_closed()
    {
        return Err("prepared snapshot did not install on the original owners".into());
    }
    comm.close();
    Ok(())
}
