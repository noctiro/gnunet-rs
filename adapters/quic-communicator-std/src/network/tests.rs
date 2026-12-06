use super::*;
use gnunet_wire::official::communicator::IpNetwork;
use std::net::{Ipv4Addr, Ipv6Addr};

const FRESHNESS: Duration = Duration::from_secs(60);

#[test]
fn old_captures_and_route_hints_cannot_keep_classifying_peers() -> io::Result<()> {
    let mut scanner = Scanner::new(interfaces::Limits::default(), FRESHNESS)?;
    let now = Instant::now();
    let expiry = now + FRESHNESS;
    scanner.install(now, Vec::new(), expiry);
    assert!(scanner.current_rows(expiry).is_none());

    scanner.install(now, Vec::new(), now);
    assert!(scanner.current_rows(now).is_some());
    assert!(scanner.current_rows(expiry).is_none());
    let remote4 = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 1234));
    let remote6 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 1234));
    for address in [remote4, remote6] {
        assert_eq!(scanner.classify(address), IpNetwork::Wan.value());
    }

    scanner.request_refresh();
    for address in [remote4, remote6] {
        assert_eq!(scanner.classify(address), IpNetwork::Unspecified.value());
    }
    for address in [
        SocketAddr::from((Ipv4Addr::LOCALHOST, 1234)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 1234)),
    ] {
        assert_eq!(scanner.classify(address), IpNetwork::Loopback.value());
    }
    Ok(())
}
