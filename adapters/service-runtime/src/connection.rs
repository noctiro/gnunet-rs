//! Uniquely owned Unix/TCP connections, independent of protocol clients.
use crate::stream::Stream;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
/// An owned dependent resource released before its original service socket.
/// This port has no protocol, DNS or acknowledgement methods.
pub trait ConnectionLease: Send {}
/// Both original owners returned when a connection already retains a lease.
pub type LeaseRejection = gnunet_types::Rejected<(Connection, Box<dyn ConnectionLease>)>;

/// Uniquely owned service stream. Drop closes only this original connection.
/// Reading/writing bytes supplies no protocol or acknowledgement authority.
pub struct Connection {
    // Fields drop in declaration order: release dependent resources while the
    // exact original socket is still open. Neither drop implies protocol success.
    lease: Option<Box<dyn ConnectionLease>>,
    stream: Stream,
}

#[cfg(unix)]
impl std::os::fd::AsFd for Connection {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        match &self.stream {
            #[cfg(unix)]
            Stream::Unix(stream) => stream.as_fd(),
            Stream::Tcp(stream) => stream.as_fd(),
        }
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for Connection {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        match &self.stream {
            Stream::Unix(stream) => stream.as_socket(),
            Stream::Tcp(stream) => stream.as_socket(),
        }
    }
}

impl Connection {
    /// Nonconsuming current socket events, independent of cached reactor hints.
    /// This does not read bytes, change cursors or infer protocol completion.
    #[cfg(any(unix, windows))]
    pub fn level_readiness(
        &self,
        interest: crate::readiness::SocketInterest,
    ) -> io::Result<Option<crate::readiness::SocketEvents>> {
        #[cfg(unix)]
        let original = std::os::fd::AsFd::as_fd(self);
        #[cfg(windows)]
        let original = std::os::windows::io::AsSocket::as_socket(self);
        gnunet_native::network::socket_readiness(original, interest)
    }
    /// Whether this original owned stream is Unix. This performs no I/O or
    /// credential lookup and supplies no peer authentication authority.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        match &self.stream {
            #[cfg(any(unix, windows))]
            Stream::Unix(_) => true,
            Stream::Tcp(_) => false,
        }
    }
    /// Query the original TCP socket's remote address, or return `None` for Unix.
    pub fn tcp_peer_address(&self) -> io::Result<Option<SocketAddr>> {
        match &self.stream {
            #[cfg(any(unix, windows))]
            Stream::Unix(_) => Ok(None),
            Stream::Tcp(stream) => stream.peer_addr().map(Some),
        }
    }
    /// Windows kernel peer PID from the original AF_UNIX socket; None for TCP.
    /// No process is opened and no user/group authentication is established.
    #[cfg(windows)]
    pub fn unix_peer_process_id(&self) -> io::Result<Option<u32>> {
        use std::os::windows::io::AsSocket;
        match &self.stream {
            Stream::Unix(stream) => {
                gnunet_native::local_socket::peer_process_id(stream.as_socket()).map(Some)
            }
            Stream::Tcp(_) => Ok(None),
        }
    }
    #[cfg(windows)]
    pub(crate) const fn windows_listener_access(
        &self,
    ) -> Option<gnunet_native::local_path::EndpointAccess> {
        match &self.stream {
            Stream::Unix(stream) => stream.listener_access(),
            Stream::Tcp(_) => None,
        }
    }
    /// Kernel-reported Unix peer UID/GID, or None for TCP. This only observes
    /// the original owned socket; it performs no account lookup or admission.
    #[cfg(unix)]
    pub fn unix_peer_credentials(&self) -> io::Result<Option<(u32, u32)>> {
        match &self.stream {
            Stream::Unix(stream) => {
                #[cfg(target_vendor = "apple")]
                {
                    use std::os::fd::AsFd;

                    // Admission uses only kernel UID/GID. Darwin's independent
                    // peer PID query can fail after disconnect even though the
                    // connect-time credentials remain available on this socket.
                    gnunet_native::network::unix_peer_ids(stream.as_fd()).map(Some)
                }
                #[cfg(not(target_vendor = "apple"))]
                {
                    let peer = stream.peer_cred()?;
                    Ok(Some((peer.uid(), peer.gid())))
                }
            }
            Stream::Tcp(_) => Ok(None),
        }
    }
    /// Retain an explicit resource lease until this original connection closes.
    /// Rejection returns both original owners unchanged; no lease is replaced.
    pub fn with_lease(mut self, lease: Box<dyn ConnectionLease>) -> Result<Self, LeaseRejection> {
        if self.lease.is_some() {
            return Err(gnunet_types::Rejected {
                reason: gnunet_types::Error::Conflict,
                value: (self, lease),
            });
        }
        self.lease = Some(lease);
        Ok(self)
    }
    /// Whether this connected stream still owns a lifetime lease. The
    /// resource may already be inactive; this supplies no protocol status.
    #[must_use]
    pub fn retains_lease(&self) -> bool {
        self.lease.is_some()
    }

    /// Take an already configured, uniquely owned Unix stream without I/O.
    /// This establishes no protocol, peer authentication or admission authority.
    #[cfg(any(unix, windows))]
    pub fn from_unix(stream: crate::local::Stream) -> Self {
        Self {
            lease: None,
            stream: Stream::Unix(stream),
        }
    }

    /// Take an already configured, uniquely owned TCP stream without I/O.
    /// The caller retains responsibility for native socket options and policy;
    /// wrapping a stream establishes no protocol or peer authentication.
    pub fn from_tcp(stream: tokio::net::TcpStream) -> Self {
        Self {
            lease: None,
            stream: Stream::Tcp(stream),
        }
    }

    /// Check for a readable byte without consuming the stream. Returns false
    /// on observed EOF and stays pending if no byte is available yet.
    pub fn poll_has_input(&self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.stream.poll_has_input(cx)
    }

    /// Poll physical write readiness. Retain the original write cursor and
    /// re-check readiness after WouldBlock; readiness does not transfer bytes.
    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_write_ready(cx)
    }

    /// Attempt one nonblocking write, reporting the actual transferred count.
    /// WouldBlock/Interrupted transfer no bytes; the caller retains its cursor.
    pub fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.try_write(bytes)
    }

    /// Attempt one nonblocking vectored write on this original socket. The count
    /// covers only actual transferred bytes in slice order; no protocol outcome
    /// or per-operation completion is inferred.
    pub fn try_write_vectored(&self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.stream.try_write_vectored(slices)
    }

    pub(crate) fn poll_send(
        &self,
        cx: &mut Context<'_>,
        mut write: impl FnMut(&Self) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        self.stream.poll_send(cx, |_| write(self))
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, slices)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    #[tokio::test]
    async fn local_input_probe_preserves_bytes_and_distinguishes_eof() -> io::Result<()> {
        use std::{future::poll_fn, time::Duration};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (socket, mut writer) = tokio::net::UnixStream::pair()?;
        let mut socket = Connection::from_unix(socket);
        tokio::time::timeout(Duration::from_secs(2), async {
            let idle = poll_fn(|cx| Poll::Ready(socket.poll_has_input(cx))).await;
            assert!(idle.is_pending());
            writer.write_all(b"ab").await?;
            assert!(poll_fn(|cx| socket.poll_has_input(cx)).await?);
            let mut bytes = [0; 2];
            socket.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"ab");
            writer.shutdown().await?;
            assert!(!poll_fn(|cx| socket.poll_has_input(cx)).await?);
            Ok(())
        })
        .await?
    }

    struct Lease {
        peer: std::os::unix::net::UnixStream,
        result: Arc<Mutex<Option<bool>>>,
    }
    impl ConnectionLease for Lease {}
    impl Drop for Lease {
        fn drop(&mut self) {
            let ok = self.peer.write_all(b"lease").is_ok();
            if let Ok(mut result) = self.result.lock() {
                *result = Some(ok);
            }
        }
    }
    fn runtime() -> io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
    }
    #[test]
    fn dependent_lease_drops_while_original_socket_is_still_open() -> io::Result<()> {
        runtime()?.block_on(async {
            let (stream, peer) = std::os::unix::net::UnixStream::pair()?;
            stream.set_nonblocking(true)?;
            let result = Arc::new(Mutex::new(None));
            let connection = Connection::from_unix(tokio::net::UnixStream::from_std(stream)?);
            let connection = connection
                .with_lease(Box::new(Lease {
                    peer,
                    result: result.clone(),
                }))
                .map_err(|r| io::Error::other(r.reason))?;
            assert!(connection.retains_lease());
            drop(connection);
            assert_eq!(
                *result.lock().map_err(|_| io::Error::other("lock"))?,
                Some(true)
            );
            Ok(())
        })
    }
    #[test]
    fn second_lease_refusal_returns_both_original_owners_without_replacement() -> io::Result<()> {
        runtime()?.block_on(async {
            let (stream, peer) = std::os::unix::net::UnixStream::pair()?;
            stream.set_nonblocking(true)?;
            let (other, second_peer) = std::os::unix::net::UnixStream::pair()?;
            let _other = other;
            let first = Arc::new(Mutex::new(None));
            let second = Arc::new(Mutex::new(None));
            let connection = Connection::from_unix(tokio::net::UnixStream::from_std(stream)?)
                .with_lease(Box::new(Lease {
                    peer,
                    result: first.clone(),
                }))
                .map_err(|r| io::Error::other(r.reason))?;
            let rejected = match connection.with_lease(Box::new(Lease {
                peer: second_peer,
                result: second.clone(),
            })) {
                Err(rejected) => rejected,
                Ok(_) => return Err(io::Error::other("lease replaced")),
            };
            assert_eq!(rejected.reason, gnunet_types::Error::Conflict);
            assert_eq!(*first.lock().map_err(|_| io::Error::other("lock"))?, None);
            assert_eq!(*second.lock().map_err(|_| io::Error::other("lock"))?, None);
            let (connection, lease) = rejected.value;
            drop(lease);
            assert_eq!(*first.lock().map_err(|_| io::Error::other("lock"))?, None);
            drop(connection);
            assert_eq!(
                *first.lock().map_err(|_| io::Error::other("lock"))?,
                Some(true)
            );
            Ok(())
        })
    }
}
