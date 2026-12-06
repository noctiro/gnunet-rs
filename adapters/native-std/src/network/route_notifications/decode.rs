//! Borrowed decoding of a single native routing socket record.
use super::{Event, invalid};
use std::{
    io,
    mem::{offset_of, size_of},
    num::NonZeroU32,
};

#[cfg(test)]
mod tests;

pub(super) fn event(packet: &[u8]) -> io::Result<Event> {
    let [low, high, version, kind, ..] = packet else {
        return Err(invalid());
    };
    if usize::from(u16::from_ne_bytes([*low, *high])) != packet.len()
        || i32::from(*version) != libc::RTM_VERSION
    {
        return Err(invalid());
    }
    match i32::from(*kind) {
        libc::RTM_NEWADDR | libc::RTM_DELADDR => {
            if packet.len() < size_of::<libc::ifa_msghdr>() {
                return Err(invalid());
            }
            let index = interface(packet, offset_of!(libc::ifa_msghdr, ifam_index))?;
            if i32::from(*kind) == libc::RTM_NEWADDR {
                Ok(Event::AddressAdded)
            } else {
                Ok(Event::AddressRemoved(index))
            }
        }
        #[cfg(target_os = "freebsd")]
        libc::RTM_IFANNOUNCE => {
            if packet.len() < size_of::<libc::if_announcemsghdr>() {
                return Err(invalid());
            }
            let action = u16_at(packet, offset_of!(libc::if_announcemsghdr, ifan_what))?;
            match i32::from(action) {
                libc::IFAN_ARRIVAL => Ok(Event::InterfaceChanged),
                libc::IFAN_DEPARTURE => {
                    interface(packet, offset_of!(libc::if_announcemsghdr, ifan_index))
                        .map(Event::InterfaceDeparted)
                }
                _ => Err(invalid()),
            }
        }
        libc::RTM_IFINFO => interface_change(packet, size_of::<libc::if_msghdr>()),
        #[cfg(target_os = "macos")]
        libc::RTM_IFINFO2 => interface_change(packet, size_of::<libc::if_msghdr2>()),
        libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE | libc::RTM_REDIRECT => {
            if default_route(packet).ok_or_else(invalid)? {
                Ok(Event::DefaultRouteChanged)
            } else {
                Ok(Event::Other)
            }
        }
        _ => Ok(Event::Other),
    }
}

fn interface_change(packet: &[u8], header_size: usize) -> io::Result<Event> {
    if packet.len() < header_size {
        return Err(invalid());
    }
    Ok(Event::InterfaceChanged)
}

fn u16_at(packet: &[u8], offset: usize) -> io::Result<u16> {
    let bytes = packet.get(offset..offset + 2).ok_or_else(invalid)?;
    Ok(u16::from_ne_bytes(bytes.try_into().map_err(|_| invalid())?))
}

fn interface(packet: &[u8], offset: usize) -> io::Result<NonZeroU32> {
    NonZeroU32::new(u32::from(u16_at(packet, offset)?)).ok_or_else(invalid)
}

const ROUTE_HEADER: usize = size_of::<libc::rt_msghdr>();
#[cfg(target_os = "macos")]
const ADDRESS_ALIGNMENT: usize = size_of::<u32>();
#[cfg(target_os = "freebsd")]
const ADDRESS_ALIGNMENT: usize = size_of::<libc::c_ulong>();
const ROUTE_WORDS: [usize; 3] = [
    offset_of!(libc::rt_msghdr, rtm_flags),
    offset_of!(libc::rt_msghdr, rtm_addrs),
    offset_of!(libc::rt_msghdr, rtm_errno),
];

fn default_route(packet: &[u8]) -> Option<bool> {
    let addresses_bytes = packet.get(ROUTE_HEADER..)?;
    let [flags_at, addresses_at, error_at] = ROUTE_WORDS;
    let word = |at| Some(i32::from_ne_bytes(packet.get(at..at + 4)?.try_into().ok()?));
    let flags = word(flags_at)?;
    let addresses = word(addresses_at)?;
    if word(error_at)? != 0
        || flags & (libc::RTF_HOST | libc::RTF_LLINFO) != 0
        || addresses & libc::RTA_DST == 0
    {
        return Some(false);
    }
    let (destination, mut rest) = take_address(addresses_bytes)?;
    if !unspecified(destination)? {
        return Some(false);
    }
    if addresses & libc::RTA_NETMASK == 0 {
        return Some(true);
    }
    if addresses & libc::RTA_GATEWAY != 0 {
        (_, rest) = take_address(rest)?;
    }
    let (mask, _) = take_address(rest)?;
    // Compact masks carry only their nonzero prefix bytes after the native
    // length and family, including a zero-length sockaddr for the /0 mask.
    Some(mask.iter().skip(2).all(|byte| *byte == 0))
}

fn unspecified(address: &[u8]) -> Option<bool> {
    let (offset, size) = match i32::from(*address.get(1)?) {
        libc::AF_INET => (offset_of!(libc::sockaddr_in, sin_addr), 4),
        libc::AF_INET6 => (offset_of!(libc::sockaddr_in6, sin6_addr), 16),
        _ => return Some(false),
    };
    address
        .get(offset..offset + size)
        .map(|bytes| bytes.iter().all(|byte| *byte == 0))
}

fn take_address(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(*bytes.first()?);
    let address = bytes.get(..length)?;
    let tail = if length == bytes.len() {
        &[]
    } else {
        bytes.get(length.max(1).next_multiple_of(ADDRESS_ALIGNMENT)..)?
    };
    Some((address, tail))
}
