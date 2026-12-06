//! Read-only macOS and FreeBSD routing-socket notifications.
use socket2::{Domain, Socket, Type};
use std::{
    io,
    mem::size_of,
    num::NonZeroU32,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
};

mod decode;

// The kernel encodes the complete record length as u16.
const MESSAGE_BYTES: usize = u16::MAX as usize;
// Allow a burst of route records to queue while the owner drains its socket.
const KERNEL_BUFFER_BYTES: usize = 128 * 1024;

/// Reusable storage for one complete native routing record.
pub struct ReceiveBuffer(Vec<u8>);

impl ReceiveBuffer {
    /// Reserve storage before registering or reading a subscription.
    ///
    /// # Errors
    /// Reports allocation failure.
    pub fn new() -> io::Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(MESSAGE_BYTES)
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
        bytes.resize(MESSAGE_BYTES, 0);
        Ok(Self(bytes))
    }
}

/// One observation decoded from the native routing socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// An address report needs a fresh complete interface snapshot.
    AddressAdded,
    /// The kernel removed an address from this native interface index.
    AddressRemoved(NonZeroU32),
    /// The kernel reported this interface's departure.
    InterfaceDeparted(NonZeroU32),
    /// An interface arrived or its link information changed.
    InterfaceChanged,
    /// A default IP route changed.
    DefaultRouteChanged,
    /// An event outside the observations exposed by this subscription.
    Other,
}

/// One original, nonblocking routing-socket subscription.
pub struct Monitor(OwnedFd);

impl Monitor {
    /// Subscribe to native route events in the calling network context.
    ///
    /// # Errors
    /// Reports native socket setup failures. The socket issues no requests.
    pub fn subscribe() -> io::Result<Self> {
        let socket = Socket::new(
            Domain::from(libc::PF_ROUTE),
            Type::from(libc::SOCK_RAW),
            None,
        )?;
        #[cfg(target_os = "freebsd")]
        report_receive_overflow(&socket)?;
        socket.set_nonblocking(true)?;
        socket.set_recv_buffer_size(KERNEL_BUFFER_BYTES)?;
        Ok(Self(socket.into()))
    }

    /// Consume one original native event using the caller's fixed-size buffer.
    ///
    /// # Errors
    /// Preserves native errors including WouldBlock. Truncated, malformed or
    /// unexpected sender records fail the original subscription.
    #[expect(
        unsafe_code,
        reason = "recvmsg borrows one original fd and bounded initialized output buffers"
    )]
    pub fn read(&self, buffer: &mut ReceiveBuffer) -> io::Result<Event> {
        let buffer = &mut buffer.0;
        // SAFETY: both native output structs permit a zero representation.
        let mut source: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        // SAFETY: all pointers and scalar fields can be initialized to zero.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut vector = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        message.msg_name = (&raw mut source).cast();
        message.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        message.msg_iov = &raw mut vector;
        message.msg_iovlen = 1;
        // SAFETY: recvmsg only writes within the supplied live buffers.
        let bytes = unsafe { libc::recvmsg(self.0.as_raw_fd(), &raw mut message, 0) };
        if bytes < 0 {
            return Err(io::Error::last_os_error());
        }
        if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || message.msg_namelen < 2
            || i32::from(source.ss_family) != libc::AF_ROUTE
        {
            return Err(invalid());
        }
        let packet = buffer.get(..bytes as usize).ok_or_else(invalid)?;
        decode::event(packet)
    }
}

#[cfg(target_os = "freebsd")]
#[expect(
    unsafe_code,
    reason = "FreeBSD SO_RERROR is not exposed by the portable socket API"
)]
fn report_receive_overflow(socket: &Socket) -> io::Result<()> {
    // FreeBSD sys/socket.h. Without this flag PF_ROUTE discards records when
    // the receive buffer fills without reporting ENOBUFS to this socket.
    const SO_RERROR: libc::c_int = 0x0002_0000;
    let enabled: libc::c_int = 1;
    // SAFETY: the socket and initialized integer stay alive for the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_RERROR,
            (&raw const enabled).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl AsFd for Monitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid native routing notification",
    )
}
