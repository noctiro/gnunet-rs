use super::*;

fn packet(kind: i32, length: usize) -> Vec<u8> {
    let mut packet = vec![0; length];
    packet[..2].copy_from_slice(&(length as u16).to_ne_bytes());
    packet[2] = libc::RTM_VERSION as u8;
    packet[3] = kind as u8;
    packet
}

fn default_with_mask(family: i32, destination_size: usize) -> Vec<u8> {
    let size = destination_size.next_multiple_of(ADDRESS_ALIGNMENT);
    let mut bytes = packet(libc::RTM_CHANGE, ROUTE_HEADER + size + ADDRESS_ALIGNMENT);
    let addresses_at = ROUTE_WORDS[1];
    bytes[addresses_at..addresses_at + 4]
        .copy_from_slice(&(libc::RTA_DST | libc::RTA_NETMASK).to_ne_bytes());
    bytes[ROUTE_HEADER] = destination_size as u8;
    bytes[ROUTE_HEADER + 1] = family as u8;
    bytes
}

#[test]
fn matches_link_change_and_only_default_ip_routes() -> io::Result<()> {
    let link = packet(libc::RTM_IFINFO, size_of::<libc::if_msghdr>());
    assert_eq!(event(&link)?, Event::InterfaceChanged);
    let mut v4 = default_with_mask(libc::AF_INET, size_of::<libc::sockaddr_in>());
    let v6 = default_with_mask(libc::AF_INET6, size_of::<libc::sockaddr_in6>());
    assert_eq!(event(&v4)?, Event::DefaultRouteChanged);
    assert_eq!(event(&v6)?, Event::DefaultRouteChanged);
    let mask = ROUTE_HEADER + size_of::<libc::sockaddr_in>().next_multiple_of(ADDRESS_ALIGNMENT);
    let mut gateway = vec![0; 10_usize.next_multiple_of(ADDRESS_ALIGNMENT)];
    gateway[0] = 10;
    gateway[1] = libc::AF_LINK as u8;
    let mut with_gateway = v4.clone();
    drop(with_gateway.splice(mask..mask, gateway));
    let length = with_gateway.len() as u16;
    with_gateway[..2].copy_from_slice(&length.to_ne_bytes());
    let addresses_at = ROUTE_WORDS[1];
    with_gateway[addresses_at..addresses_at + 4]
        .copy_from_slice(&(libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK).to_ne_bytes());
    assert_eq!(event(&with_gateway)?, Event::DefaultRouteChanged);

    v4[mask] = 5;
    let padded_mask = 5_usize.next_multiple_of(ADDRESS_ALIGNMENT);
    let length = mask + padded_mask;
    v4.resize(length, 0);
    v4[..2].copy_from_slice(&(length as u16).to_ne_bytes());
    v4[mask + 4] = 0xff;
    assert_eq!(event(&v4)?, Event::Other);
    let mut truncated = v6;
    truncated.truncate(ROUTE_HEADER);
    truncated[..2].copy_from_slice(&(ROUTE_HEADER as u16).to_ne_bytes());
    assert!(event(&truncated).is_err_and(|e| e.kind() == io::ErrorKind::InvalidData));
    Ok(())
}

#[test]
fn an_original_address_removal_preserves_the_native_interface_index() -> io::Result<()> {
    let mut packet = [0; size_of::<libc::ifa_msghdr>()];
    let length = u16::try_from(packet.len()).map_err(io::Error::other)?;
    packet[..2].copy_from_slice(&length.to_ne_bytes());
    packet[2] = libc::RTM_VERSION as u8;
    packet[3] = libc::RTM_DELADDR as u8;
    let offset = offset_of!(libc::ifa_msghdr, ifam_index);
    packet[offset..offset + 2].copy_from_slice(&7_u16.to_ne_bytes());
    let index = NonZeroU32::new(7).ok_or_else(invalid)?;
    assert_eq!(event(&packet)?, Event::AddressRemoved(index));
    assert!(event(&packet[..packet.len() - 1]).is_err());
    packet[3] = libc::RTM_NEWADDR as u8;
    assert_eq!(event(&packet)?, Event::AddressAdded);
    packet[offset..offset + 2].fill(0);
    assert!(event(&packet).is_err_and(|e| e.kind() == io::ErrorKind::InvalidData));
    Ok(())
}
