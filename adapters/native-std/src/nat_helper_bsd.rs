//! Explicit Darwin/modern FreeBSD NAT-helper native boundary.
//!
//! Open privileged raw descriptors before inspecting helper input, then call
//! the helper runtime’s credential transition in the single-threaded child. No operation here
//! is invoked implicitly. FreeBSD packet handling targets the network-order ABI
//! introduced in FreeBSD 11, rather than historical BSD raw-header conventions.
use std::{
    io,
    mem::size_of,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};

/// Open the privileged full-header IPv4 writer, with close-on-exec set before
/// returning its unique ownership. It is not yet configured for packet output.
pub fn open_raw_send() -> io::Result<OwnedFd> {
    open_raw(libc::IPPROTO_RAW)
}

/// Open the privileged IPv4 ICMP reader. Raw input includes the outer IP header.
pub fn open_raw_icmp() -> io::Result<OwnedFd> {
    open_raw(libc::IPPROTO_ICMP)
}

#[expect(
    unsafe_code,
    reason = "socket returns one fresh descriptor, adopted once; fcntl uses constant integer commands on that retained descriptor"
)]
fn open_raw(protocol: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: target libc supplies the socket constants; no pointer is passed.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful socket returned one fresh descriptor owned only here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // Darwin has no SOCK_CLOEXEC. This dedicated helper is single-threaded and
    // does not exec/spawn between socket and fcntl. A failure drops the same fd.
    // SAFETY: F_GETFD takes no variadic argument and borrows the retained fd.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFD takes the initialized c_int flags; it does not adopt fd.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Enable full-header IPv4 output and broadcast on the retained raw socket.
/// Both options must actually succeed; the caller retains its descriptor.
#[expect(
    unsafe_code,
    reason = "setsockopt borrows a live owned fd and reads a correctly sized initialized c_int only during each call"
)]
pub fn configure_raw(fd: &impl AsFd) -> io::Result<()> {
    let one: libc::c_int = 1;
    for (level, option) in [
        (libc::SOL_SOCKET, libc::SO_BROADCAST),
        (libc::IPPROTO_IP, libc::IP_HDRINCL),
    ] {
        // SAFETY: fd and the aligned initialized value remain live for the call;
        // target libc supplies all constants and exact socklen_t representation.
        if unsafe {
            libc::setsockopt(
                fd.as_fd().as_raw_fd(),
                level,
                option,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid raw ICMP kernel envelope",
    )
}

/// Restore the raw ICMP kernel representation to network-order packet bytes for
/// the existing pure NAT parser. This is not an integrity/authenticity receipt.
/// Only a validated outer IPv4 header and Darwin's type11/code0 quoted length
/// are changed; original checksums and all remaining bytes are retained.
/// Failure leaves the caller's packet unchanged. Never call twice on a Darwin
/// packet or pass ordinary network-order input as a Darwin raw-kernel packet.
pub fn normalize_received(packet: &mut [u8]) -> io::Result<()> {
    let h = packet.get(..20).ok_or_else(malformed)?;
    let ihl = usize::from(h[0] & 15) * 4;
    if h[0] >> 4 != 4 || !(20..=60).contains(&ihl) || ihl > packet.len() {
        return Err(malformed());
    }
    #[cfg(target_os = "macos")]
    {
        // XNU ip_input supplies host-order payload length and fragment offset.
        // icmp_input's error delivery additionally converts the quoted ip_len
        // to host order before the packet is handed to raw ICMP listeners.
        let total = usize::from(u16::from_ne_bytes([h[2], h[3]]))
            .checked_add(ihl)
            .filter(|n| *n == packet.len())
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(malformed)?;
        let offset = u16::from_ne_bytes([h[6], h[7]]);
        let quote =
            if h[9] == libc::IPPROTO_ICMP as u8 && packet.get(ihl..ihl + 2) == Some(&[11, 0]) {
                let start = ihl.checked_add(8).ok_or_else(malformed)?;
                let quoted = packet.get(start..start + 20).ok_or_else(malformed)?;
                let qihl = usize::from(quoted[0] & 15) * 4;
                let length = u16::from_ne_bytes([quoted[2], quoted[3]]);
                if quoted[0] >> 4 != 4
                    || !(20..=60).contains(&qihl)
                    || usize::from(length) < qihl
                    || packet.get(start..start + qihl).is_none()
                {
                    return Err(malformed());
                }
                Some((start + 2, length))
            } else {
                None
            };
        // All validation precedes mutation, and only kernel-altered fields are
        // restored. In particular the quoted ip_off remains network order.
        packet[2..4].copy_from_slice(&total.to_be_bytes());
        packet[6..8].copy_from_slice(&offset.to_be_bytes());
        if let Some((at, length)) = quote {
            packet[at..at + 2].copy_from_slice(&length.to_be_bytes());
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        // FreeBSD 11+ leaves every raw IPv4 header field in network order.
        if usize::from(u16::from_be_bytes([h[2], h[3]])) != packet.len() {
            return Err(malformed());
        }
    }
    Ok(())
}
