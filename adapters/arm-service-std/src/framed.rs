//! Persistent official4-byte framing and exact service MQ send-attempt ownership.
//! No service operation or processing confirmation is inferred from socket bytes.
use gnunet_service_runtime::{
    connection::Connection,
    framing::{FrameReadError, FrameReader, HEADER_LEN, ReadStep},
};
use std::{
    collections::VecDeque,
    fmt, io,
    task::{Context, Poll},
};
/// Explicit transport frame/queue failure, independent of service semantics.
#[derive(Debug)]
pub enum Error {
    /// Native stream operation failed.
    Io(io::Error),
    /// Wire size is below the official4-byte header.
    Malformed,
    /// Earlier terminal framing/IO failure; no new socket read is attempted.
    Closed,
    /// Explicit caller frame/queue resource maximum was exceeded.
    Capacity,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Malformed => f.write_str("invalid official frame size"),
            Self::Capacity => f.write_str("bounded stream capacity"),
            Self::Closed => f.write_str("retired framed stream"),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
/// Complete borrowed incoming frame or actual stream EOF.
#[derive(Debug)]
pub enum Received<'a> {
    /// This exact immutable complete frame remains pending until consume_frame.
    Frame(&'a [u8]),
    /// Actual native EOF; partial records whether an incomplete frame was present.
    Eof {
        /// Whether an original header/body was truncated.
        partial: bool,
    },
}
/// Exclusive space for the complete frame whose bytes passed admission.
pub(crate) struct SendSlot<'a> {
    connection: &'a mut FramedConnection,
    len: usize,
}

impl SendSlot<'_> {
    pub(crate) fn commit(self, bytes: Vec<u8>) {
        debug_assert_eq!(self.len, bytes.len());
        self.connection.pending_bytes += self.len;
        self.connection.tx.push_back(bytes);
    }
}

/// Owned accepted connection with bounded original RX and durable FIFO TX state.
/// Dropping a pending receive/send future never swaps this descriptor or cursor.
pub struct FramedConnection {
    rx: FrameReader,
    failed: bool,
    tx: VecDeque<Vec<u8>>,
    // Only the head can start a send. Some(0) records an actual EAGAIN/EINTR
    // attempt that has not transferred bytes.
    tx_head_offset: Option<usize>,
    pending_bytes: usize,
    max_pending_bytes: usize,
    max_frames: usize,
    io_slice: usize,
}
impl FramedConnection {
    /// Validate queue and receive bounds without allocating frame storage.
    /// The caller owns peer policy and core admission.
    pub fn new(
        stream: Connection,
        max_frame: usize,
        max_pending_bytes: usize,
        max_frames: usize,
        io_slice: usize,
    ) -> Result<Self, Error> {
        if max_pending_bytes < HEADER_LEN || max_frames == 0 {
            return Err(Error::Capacity);
        }
        let rx = FrameReader::new(stream, max_frame, io_slice).map_err(|_| Error::Capacity)?;
        Ok(Self {
            rx,
            failed: false,
            tx: VecDeque::new(),
            tx_head_offset: None,
            pending_bytes: 0,
            max_pending_bytes,
            max_frames,
            io_slice,
        })
    }
    /// Copy one exact complete official envelope into durable ownership before
    /// the producer releases its borrowed frame ticket. Rejection is atomic.
    pub fn enqueue(&mut self, frame: &[u8]) -> Result<(), Error> {
        let slot = self.reserve(frame)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(frame.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(frame);
        slot.commit(bytes);
        Ok(())
    }

    pub(crate) fn reserve(&mut self, frame: &[u8]) -> Result<SendSlot<'_>, Error> {
        if self.failed {
            return Err(Error::Closed);
        }
        if frame.len() < HEADER_LEN
            || usize::from(u16::from_be_bytes([frame[0], frame[1]])) != frame.len()
        {
            return Err(Error::Malformed);
        }
        if self.tx.len() == self.max_frames
            || self
                .pending_bytes
                .checked_add(frame.len())
                .is_none_or(|n| n > self.max_pending_bytes)
        {
            return Err(Error::Capacity);
        }
        self.tx.try_reserve(1).map_err(|_| Error::Capacity)?;
        Ok(SendSlot {
            connection: self,
            len: frame.len(),
        })
    }
    /// Transfer only this original socket; queued metadata/buffers are dropped.
    /// Used for official persisted clients whose descriptor closes at owner drop.
    pub fn into_connection(self) -> Connection {
        self.rx.into_connection()
    }
    /// Bytes physically retained in the current incomplete/complete RX frame.
    /// A changed cursor after Pending is real ordinary work, before IDLE timers.
    pub fn buffered_bytes(&self) -> usize {
        self.rx.used()
    }
    /// Actual durable unsent byte count, including the remaining partial head.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }
    /// Logical source MQ length. Only the actual in-flight head is excluded;
    /// readiness without an eligible write attempt never changes this count.
    pub fn mq_length(&self) -> usize {
        self.tx.len() - usize::from(self.tx_head_offset.is_some())
    }
    /// Whether no durable envelope remains to write.
    pub fn tx_empty(&self) -> bool {
        self.tx.is_empty()
    }
    /// Consume a fully dispatched original RX frame and erase only its used bytes.
    pub fn consume_frame(&mut self) -> Result<(), Error> {
        if self.rx.release() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
    /// Nonconsuming actual readiness for enabled ordinary RX/TX tasks. Empty TX
    /// does not request POLLOUT, so idle writable sockets cannot starve IDLE.
    pub fn ordinary_ready(&self) -> io::Result<bool> {
        use gnunet_service_runtime::readiness::SocketInterest;
        let receive = self.rx.is_reading() && !self.failed;
        let transmit = !self.tx.is_empty() && !self.failed;
        let interest = match (receive, transmit) {
            (true, true) => SocketInterest::ReadWrite,
            (true, false) => SocketInterest::Readable,
            (false, true) => SocketInterest::Writable,
            (false, false) => return Ok(false),
        };
        Ok(self.rx.connection().level_readiness(interest)?.is_some())
    }
    /// A borrowed frame cannot remain live while its RX storage is consumed:
    ///
    /// ```compile_fail,E0499
    /// use gnunet_arm_service_host::framed::{FramedConnection,Received,Error};
    /// use std::task::{Context,Poll};
    /// fn invalid(connection:&mut FramedConnection,cx:&mut Context<'_>)->Result<(),Error> {
    ///     if let Poll::Ready(Ok(Received::Frame(bytes)))=connection.poll_receive(cx) {
    ///         connection.consume_frame()?;
    ///         assert!(!bytes.is_empty());
    ///     }
    ///     Ok(())
    /// }
    /// ```
    ///
    /// Copying into independently owned output before consuming is valid:
    ///
    /// ```
    /// use gnunet_arm_service_host::framed::{FramedConnection,Received,Error};
    /// use std::task::{Context,Poll};
    /// fn retain(connection:&mut FramedConnection,cx:&mut Context<'_>)->Result<Option<Vec<u8>>,Error> {
    ///     if let Poll::Ready(Ok(Received::Frame(bytes)))=connection.poll_receive(cx) {
    ///         let owned=bytes.to_vec();
    ///         connection.consume_frame()?;
    ///         return Ok(Some(owned));
    ///     }
    ///     Ok(None)
    /// }
    /// ```
    ///
    /// Poll one original header/body. Partial data is retained. A complete frame
    /// is returned repeatedly until explicit consumption, so canceled dispatch
    /// cannot overwrite bytes or silently advance to the next operation.
    pub fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<Result<Received<'_>, Error>> {
        if self.failed {
            return Poll::Ready(Err(Error::Closed));
        }
        if self.rx.frame().is_none() {
            match self.rx.poll_read(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(ReadStep::Progress {
                    complete: false, ..
                })) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Ok(ReadStep::Progress { complete: true, .. })) => {}
                Poll::Ready(Ok(ReadStep::Eof)) => {
                    return Poll::Ready(Ok(Received::Eof { partial: false }));
                }
                Poll::Ready(Err(error)) => {
                    let error = match error {
                        FrameReadError::MalformedLength => Error::Malformed,
                        FrameReadError::FrameLimit | FrameReadError::Allocation => Error::Capacity,
                        FrameReadError::Io(error) => Error::Io(error),
                        FrameReadError::Truncated => {
                            return Poll::Ready(Ok(Received::Eof { partial: true }));
                        }
                    };
                    self.failed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(self.rx.frame().map(Received::Frame).ok_or(Error::Malformed))
    }
    /// Perform at most one actual eligible write syscall. Positive, EAGAIN and
    /// EINTR first attempts mark the head in-flight; zero/fatal returns do not.
    /// True reports actual transfer/attempt work, never application processing.
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, Error>> {
        if self.failed {
            return Poll::Ready(Err(Error::Closed));
        }
        let Some(head) = self.tx.front() else {
            return Poll::Ready(Ok(false));
        };
        let stream = self.rx.connection();
        match stream.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.failed = true;
                return Poll::Ready(Err(Error::Io(error)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let offset = self.tx_head_offset.unwrap_or(0);
        let end = head.len().min(offset.saturating_add(self.io_slice));
        let sent = match stream.try_write(&head[offset..end]) {
            Ok(0) => {
                self.failed = true;
                return Poll::Ready(Err(Error::Io(io::ErrorKind::WriteZero.into())));
            }
            Ok(n) => n,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                self.tx_head_offset = Some(offset);
                cx.waker().wake_by_ref();
                return Poll::Ready(Ok(true));
            }
            Err(error) => {
                self.failed = true;
                return Poll::Ready(Err(Error::Io(error)));
            }
        };
        let offset = offset + sent;
        self.pending_bytes -= sent;
        if offset == head.len() {
            drop(self.tx.pop_front());
            self.tx_head_offset = None;
        } else {
            self.tx_head_offset = Some(offset);
        }
        Poll::Ready(Ok(true))
    }
}
