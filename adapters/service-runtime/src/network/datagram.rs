//! Shared UDP receive storage for caller-driven socket owners.

use gnunet_types::Error;
use std::{
    borrow::Cow,
    collections::TryReserveError,
    fmt, io, mem,
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll, ready},
};
use tokio::net::UdpSocket;
use zeroize::Zeroize;

struct Storage {
    maximum: usize,
    erase: bool,
    idle: Mutex<Vec<u8>>,
}

/// Cloneable receive workspace with a fixed datagram limit and one cached buffer.
///
/// Clones share storage only. The caller owns its socket, readiness and request
/// state. The buffer is allocated on demand and no lock is held during I/O or
/// callback dispatch. An overlapping lease borrows a temporary buffer.
#[derive(Clone)]
pub struct DatagramScratch(Arc<Storage>);

impl fmt::Debug for DatagramScratch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatagramScratch")
            .field("maximum", &self.maximum())
            .finish_non_exhaustive()
    }
}

impl DatagramScratch {
    /// Set the largest permitted datagram without allocating the receive buffer.
    /// The limit must fit the ordinary UDP length field.
    pub fn new(maximum: usize) -> Result<Self, Error> {
        Self::with_erasure(maximum, false)
    }

    /// Allocate on first use and erase received bytes before reusing the buffer.
    /// A failed native read erases the whole buffer unless the socket would block.
    ///
    /// # Errors
    /// Returns [`Error::InvalidInput`] if `maximum` exceeds `u16::MAX`.
    pub fn zeroizing(maximum: usize) -> Result<Self, Error> {
        Self::with_erasure(maximum, true)
    }

    fn with_erasure(maximum: usize, erase: bool) -> Result<Self, Error> {
        if maximum > usize::from(u16::MAX) {
            return Err(Error::InvalidInput);
        }
        Ok(Self(Arc::new(Storage {
            maximum,
            erase,
            idle: Mutex::new(Vec::new()),
        })))
    }

    /// Maximum complete datagram length.
    #[must_use]
    pub fn maximum(&self) -> usize {
        self.0.maximum
    }

    /// Borrow storage after the socket becomes readable. This separate step
    /// lets a caller recheck its deadline after allocation and before I/O.
    pub fn lease(&self) -> Result<DatagramLease<'_>, TryReserveError> {
        let mut bytes = mem::take(&mut *self.0.idle.lock().unwrap_or_else(PoisonError::into_inner));
        if bytes.is_empty() {
            // An extra byte reveals an oversized datagram on platforms that
            // return its clipped length instead of a native receive error.
            let extent = self.maximum() + 1;
            bytes.try_reserve_exact(extent)?;
            bytes.resize(extent, 0);
        }
        Ok(DatagramLease {
            scratch: Cow::Borrowed(self),
            bytes,
            received: 0,
        })
    }

    /// Wait for readiness without borrowing storage, then try one receive.
    /// False readiness rearms the same socket without reporting a datagram.
    pub fn poll_recv_from(
        &self,
        socket: &UdpSocket,
        cx: &mut Context<'_>,
    ) -> Poll<Result<DatagramRead<'_>, DatagramReceiveError>> {
        loop {
            ready!(socket.poll_recv_ready(cx)).map_err(DatagramReceiveError::Socket)?;
            match self
                .lease()
                .map_err(DatagramReceiveError::Allocation)?
                .try_recv_from(socket)
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return Poll::Ready(result.map_err(DatagramReceiveError::Socket)),
            }
        }
    }
}

/// Exclusive scratch for one nonblocking receive. Drop returns the buffer to
/// the workspace if it has room to cache it.
pub struct DatagramLease<'a> {
    scratch: Cow<'a, DatagramScratch>,
    bytes: Vec<u8>,
    received: usize,
}

impl fmt::Debug for DatagramLease<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatagramLease")
            .finish_non_exhaustive()
    }
}

impl<'a> DatagramLease<'a> {
    /// Attempt a receive on the caller's socket. Errors preserve the native
    /// cause and return the storage; no datagram was observed on `WouldBlock`.
    pub fn try_recv_from(mut self, socket: &UdpSocket) -> io::Result<DatagramRead<'a>> {
        let (len, source) = match socket.try_recv_from(&mut self.bytes) {
            Ok(packet) => packet,
            Err(error) => {
                if error.kind() != io::ErrorKind::WouldBlock {
                    self.received = self.bytes.len();
                }
                return Err(error);
            }
        };
        self.received = len.min(self.bytes.len());
        if len > self.scratch.maximum() {
            return Ok(DatagramRead::Oversized { source, len });
        }
        Ok(DatagramRead::Complete(ReceivedDatagram {
            lease: self,
            source,
        }))
    }

    fn into_retained(mut self) -> DatagramLease<'static> {
        DatagramLease {
            scratch: Cow::Owned(self.scratch.as_ref().clone()),
            bytes: mem::take(&mut self.bytes),
            received: self.received,
        }
    }
}

impl Drop for DatagramLease<'_> {
    fn drop(&mut self) {
        if self.bytes.is_empty() {
            return;
        }
        if self.scratch.0.erase {
            self.bytes[..self.received].zeroize();
        }
        // Only taking or replacing a vector occurs under this lock. The
        // cached buffer remains valid even if a previous holder unwound.
        let mut idle = self
            .scratch
            .0
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if idle.is_empty() {
            *idle = mem::take(&mut self.bytes);
        }
    }
}

/// An observed receive at the configured packet limit.
#[derive(Debug)]
pub enum DatagramRead<'a> {
    /// The complete payload is present.
    Complete(ReceivedDatagram<'a>),
    /// An oversized datagram was consumed and its bytes were discarded.
    Oversized {
        /// Actual numeric sender returned by the socket.
        source: SocketAddr,
        /// Length reported by the receive call; it may have been clipped.
        len: usize,
    },
}

impl DatagramRead<'_> {
    /// Bytes reported by this successful native receive, possibly clipped on
    /// an oversized datagram. This is not necessarily its full wire length.
    #[must_use]
    pub const fn received_len(&self) -> usize {
        match self {
            Self::Complete(packet) => packet.lease.received,
            Self::Oversized { len, .. } => *len,
        }
    }
}

/// Actual sender and complete payload, with exclusive use of the receive buffer.
#[derive(Debug)]
pub struct ReceivedDatagram<'a> {
    lease: DatagramLease<'a>,
    source: SocketAddr,
}

impl ReceivedDatagram<'_> {
    /// Actual numeric sender returned by the socket.
    #[must_use]
    pub const fn source(&self) -> SocketAddr {
        self.source
    }

    /// Exact complete payload, excluding unused storage.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.lease.bytes[..self.lease.received]
    }

    /// Move this receive buffer into a datagram that can outlive the workspace borrow.
    ///
    /// This neither allocates nor copies payload bytes. Dropping the datagram
    /// returns the buffer to the workspace if its cache is still empty.
    #[must_use]
    pub fn into_retained(self) -> ReceivedDatagram<'static> {
        ReceivedDatagram {
            lease: self.lease.into_retained(),
            source: self.source,
        }
    }
}

/// Failure to obtain storage or observe a native datagram.
#[derive(Debug)]
pub enum DatagramReceiveError {
    /// Allocation failed before attempting the receive.
    Allocation(TryReserveError),
    /// Native readiness or receive failure.
    Socket(io::Error),
}

impl fmt::Display for DatagramReceiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allocation(error) => write!(formatter, "UDP receive storage: {error}"),
            Self::Socket(error) => write!(formatter, "UDP receive: {error}"),
        }
    }
}

impl std::error::Error for DatagramReceiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Allocation(error) => Some(error),
            Self::Socket(error) => Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DatagramRead, DatagramScratch};
    use std::{future::poll_fn, time::Duration};
    use tokio::{net::UdpSocket, time::timeout};

    #[tokio::test(flavor = "current_thread")]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert observed socket and buffer state"
    )]
    async fn zeroizing_workspace_erases_a_retained_datagram_before_recycling()
    -> Result<(), Box<dyn std::error::Error>> {
        let sender = UdpSocket::bind("127.0.0.1:0").await?;
        let receiver = UdpSocket::bind("127.0.0.1:0").await?;
        let scratch = DatagramScratch::zeroizing(16)?;
        sender.send_to(b"packet", receiver.local_addr()?).await?;
        let observed = timeout(
            Duration::from_secs(2),
            poll_fn(|cx| scratch.poll_recv_from(&receiver, cx)),
        )
        .await??;
        let DatagramRead::Complete(packet) = observed else {
            return Err("complete packet expected".into());
        };
        let packet = packet.into_retained();
        assert_eq!(packet.bytes(), b"packet");
        let address = packet.bytes().as_ptr().addr();
        drop(packet);

        let recycled = scratch.lease()?;
        assert_eq!(recycled.bytes.as_ptr().addr(), address);
        assert_eq!(recycled.bytes.as_slice(), &[0; 17]);
        Ok(())
    }
}
