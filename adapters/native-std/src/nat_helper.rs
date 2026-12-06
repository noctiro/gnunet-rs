//! Linux NAT-helper native boundary. Call raw capture first, then permanently
//! drop IDs/capabilities before arguments, diagnostics, socket options or I/O.
//! These functions are never invoked implicitly or by another service owner.
use std::{
    io,
    mem::size_of,
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};
/// Open only the privileged raw IPv4 write descriptor. No input is inspected.
#[expect(
    unsafe_code,
    reason = "Linux socket returns a fresh exclusively owned descriptor; only nonnegative results are adopted exactly once"
)]
pub fn open_raw_send() -> io::Result<OwnedFd> {
    // SAFETY: all socket arguments are constant Linux ABI values, with no pointers.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_RAW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful socket created one fresh fd not owned elsewhere.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
/// Open only the privileged raw IPv4 ICMP input descriptor.
#[expect(
    unsafe_code,
    reason = "Linux socket returns a fresh exclusively owned descriptor; only nonnegative results are adopted exactly once"
)]
pub fn open_raw_icmp() -> io::Result<OwnedFd> {
    // SAFETY: constant arguments and no external pointers.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh successful socket fd has one unique Rust owner.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
/// Enable actual IPv4 full-header raw output after the drop. The borrowed fd
/// remains caller-owned; both SO_BROADCAST and IP_HDRINCL must really succeed.
#[expect(
    unsafe_code,
    reason = "setsockopt borrows an owned socket and a correctly sized initialized c_int; it neither adopts nor closes the descriptor"
)]
pub fn configure_raw(fd: &impl AsFd) -> io::Result<()> {
    let one: libc::c_int = 1;
    for (level, option) in [
        (libc::SOL_SOCKET, libc::SO_BROADCAST),
        (libc::IPPROTO_IP, libc::IP_HDRINCL),
    ] {
        // SAFETY: fd is borrowed live; option data is an aligned c_int of exact length,
        // and the OS only reads it during this synchronous call.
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
