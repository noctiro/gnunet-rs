use super::*;
use std::{iter, net::SocketAddr};

#[test]
fn selects_each_ip_family_and_keeps_other_communicator_policies() -> Result<(), Box<dyn Error>> {
    for literal in ["127.0.0.1:0", "[::1]:0"] {
        let ip = IpBindings::try_from(literal.parse::<SocketAddr>()?)?;
        let mut config = Configuration::default();
        config.set_value(b"communicator-tcp", b"BINDTO", Some(b"127.0.0.1:0"))?;
        config.set_value(b"communicator-http3", b"BINDTO", Some(literal.as_bytes()))?;
        config.set_value(b"dhtu-ip", b"ENABLED", Some(b"YES"))?;

        let prepared = CommunicatorSelection {
            tcp: TcpSelection::OutboundOnly,
            udp: IpListenerSelection::Explicit(ip),
            quic: IpListenerSelection::Explicit(QuicBindings::try_from_addresses(ip.addresses())?),
            ..Default::default()
        }
        .prepare(&mut config, Path::new("."), iter::empty())?;
        assert!(matches!(prepared.tcp, Some(TcpIngress::OutboundOnly)));
        assert_eq!(prepared.udp, Some(UdpIngress::Explicit(ip)));
        assert!(prepared.quic.is_some());
        assert!(prepared.http3.is_some());
        assert_eq!(
            config.get_optional_yesno(b"dhtu-ip", b"ENABLED")?,
            Some(true)
        );
    }
    Ok(())
}

#[test]
fn disabled_communicators_ignore_unused_configuration() -> Result<(), Box<dyn Error>> {
    let mut config = Configuration::default();
    config.set_value(b"communicator-udp", b"BINDTO6", Some(b"invalid"))?;
    config.set_value(b"communicator-quic", b"BINDTO", Some(b"invalid"))?;
    config.set_value(b"communicator-http3", b"BINDTO", Some(b"invalid"))?;
    config.set_value(b"communicator-unix", b"UNIXPATH", Some(b"invalid"))?;

    assert!(
        CommunicatorSelection::default()
            .prepare(&mut config, Path::new("."), iter::empty())
            .is_err()
    );
    let prepared = CommunicatorSelection::outbound_tcp_only().prepare(
        &mut config,
        Path::new("."),
        iter::empty(),
    )?;
    assert!(matches!(prepared.tcp, Some(TcpIngress::OutboundOnly)));
    assert!(prepared.udp.is_none() && prepared.quic.is_none() && prepared.http3.is_none());
    #[cfg(unix)]
    assert!(prepared.unix.is_none());
    Ok(())
}
