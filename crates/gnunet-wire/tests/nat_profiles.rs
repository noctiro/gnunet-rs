//! Native producer ABIs remain explicit; wrong-family bytes are never normalized.
use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use gnunet_wire::official::nat::{Address, Endian, Profile, RawAddress, Request};
type Result<T = ()> = std::result::Result<T, gnunet_types::Error>;

#[test]
fn ipv4_socket_preserves_the_address_and_port_zero() {
    let ip = [192, 0, 2, 7];
    let socket = SocketAddr::from((ip, 0));
    let address = Address::V4 { ip, port: 0 };
    assert_eq!(Address::from(socket), address);
    assert_eq!(address.socket_addr(), Some(socket));
}

#[test]
fn windows_ipv6_retains_native_fields_and_refuses_unix_producer_profiles() -> Result {
    let socket = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from_octets([0x21; 16]),
        2086,
        0x1234_5678,
        9,
    ));
    let address = Address::from(socket);
    let mut bytes = [0; 28];
    address.encode(Profile::windows(Endian::Little), &mut bytes)?;
    assert_eq!(&bytes[..4], &[23, 0, 8, 38]);
    assert_eq!(&bytes[4..8], &[0x78, 0x56, 0x34, 0x12]);
    assert_eq!(&bytes[8..24], &[0x21; 16]);
    assert_eq!(&bytes[24..], &[9, 0, 0, 0]);
    assert_eq!(
        RawAddress::decode(&bytes, Profile::windows(Endian::Little))?
            .address()
            .socket_addr(),
        Some(socket)
    );
    for profile in [
        Profile::linux(Endian::Little),
        Profile::darwin(Endian::Little),
        Profile::freebsd(Endian::Little),
    ] {
        assert!(RawAddress::decode(&bytes, profile).is_err());
    }
    Ok(())
}
#[test]
fn windows_local_address_preserves_every_native_path_byte() -> Result {
    let mut path = [0; 108];
    path[..4].copy_from_slice(b"C:\\s");
    path[107] = 0xff;
    let address = Address::Unix(&path);
    let mut bytes = [0; 110];
    address.encode(Profile::windows(Endian::Little), &mut bytes)?;
    assert_eq!(&bytes[..2], &[1, 0]);
    assert_eq!(&bytes[2..], &path);
    let decoded = RawAddress::decode(&bytes, Profile::windows(Endian::Little))?.address();
    assert_eq!(decoded, address);
    assert_eq!(decoded.socket_addr(), None);
    Ok(())
}

#[test]
fn global_hint_preserves_ipv6_text_and_checks_the_native_length() -> Result {
    let address: &[u8; 21] = b"2001:db8:1010:2020::7";
    let [high, low] = 21u16.to_be_bytes();
    for (profile, length) in [
        (Profile::linux(Endian::Little), [high, low, 0, 0]),
        (Profile::linux(Endian::Big), [0, 0, high, low]),
    ] {
        let mut frame = [0; 64];
        let size = Request::AddGlobal { address }.encode(profile, &mut frame)?;
        assert_eq!(&frame[4..8], &length);
        assert!(matches!(
            Request::decode(&frame[..size], profile)?,
            Request::AddGlobal { address: decoded } if decoded == address
        ));
        frame[4..8].fill(0xff);
        assert!(Request::decode(&frame[..size], profile).is_err());
    }
    Ok(())
}
