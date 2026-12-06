//! Closed upstream choices; native provider traffic uses Network.framework.
use gnunet_apple_dns_proxy::SiteLocalInterface;
use gnunet_apple_dns_proxy::{
    Connection, ConnectionRetirement, MAX_TCP_CHUNK_BYTES, SiteLocalTcpRoute, TcpFlow,
};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{io::AsyncWrite, net::TcpStream, time::Instant};
use zeroize::{Zeroize, Zeroizing};

/// A qualified original connected socket or native provider connection.
/// Socket construction does not establish provider recursion exclusion.
pub struct TcpUpstream(Backend);
enum Backend {
    Socket(Socket),
    PendingNative(PendingNative),
    Native(Box<Native>),
    Closed,
}
struct PendingNative {
    site_interface: Option<SiteLocalInterface>,
    binding_retry: Option<BindingRetry>,
}
struct BindingRetry {
    check_at: Instant,
    interval: Duration,
}
impl BindingRetry {
    // NetworkExtension exposes no notification for the app binding. Reuse
    // the relay timer and back off to limit observations on busy providers.
    const FIRST_INTERVAL: Duration = Duration::from_millis(20);
    const MAX_INTERVAL: Duration = Duration::from_millis(320);

    fn after(previous: Option<&Self>, now: Instant, until: Instant) -> Self {
        let interval = previous
            .map_or(Self::FIRST_INTERVAL, |last| last.interval * 2)
            .min(Self::MAX_INTERVAL);
        Self {
            check_at: now + interval.min(until.saturating_duration_since(now)),
            interval,
        }
    }
}
struct Socket {
    stream: TcpStream,
    read_buffer: Option<Zeroizing<Vec<u8>>>,
}
struct Native {
    connection: Connection,
    read: ReadState,
    write: WriteState,
    closing: bool,
}
enum ReadState {
    Idle,
    Pending,
    Buffered(Received),
    End,
    Failed(Option<io::Error>),
}
#[derive(Clone, Copy)]
enum WriteState {
    Idle,
    Pending(usize),
    Finishing,
    Finished,
    Failed,
}
struct Received {
    bytes: Zeroizing<Vec<u8>>,
    read: usize,
    after: ReadEnd,
}
enum ReadEnd {
    More,
    Eof,
    Error(io::Error),
}
impl From<ReadEnd> for ReadState {
    fn from(end: ReadEnd) -> Self {
        match end {
            ReadEnd::More => Self::Idle,
            ReadEnd::Eof => Self::End,
            ReadEnd::Error(error) => Self::Failed(Some(error)),
        }
    }
}
impl TcpUpstream {
    pub(super) const fn pending_native(site_interface: Option<SiteLocalInterface>) -> Self {
        Self(Backend::PendingNative(PendingNative {
            site_interface,
            binding_retry: None,
        }))
    }
    /// Adopt a connected socket qualified by the caller for this deployment.
    pub fn socket(stream: TcpStream) -> Self {
        Self(Backend::Socket(Socket {
            stream,
            read_buffer: Some(Zeroizing::default()),
        }))
    }
    fn native(connection: Connection) -> Self {
        Self(Backend::Native(Box::new(Native {
            connection,
            read: ReadState::Idle,
            write: WriteState::Idle,
            closing: false,
        })))
    }
    /// Check a prepared upstream before submitting the original flow's open.
    /// A supplied socket can match only a flow without a required native interface.
    pub(super) fn matches_flow(&self, flow: &TcpFlow) -> io::Result<bool> {
        match &self.0 {
            // This private backend constructs its connection from the relay's
            // own flow after that flow has opened.
            Backend::PendingNative(_) => Ok(true),
            Backend::Socket(socket) => Ok(!flow.requires_original_interface()
                && super::same_endpoint(flow.remote_addr()?, socket.stream.peer_addr()?)),
            Backend::Closed | Backend::Native(_) => Err(closed()),
        }
    }
    /// Original peer observations, preserving native scoped address identity.
    /// # Errors
    /// A supplied socket's original native peer lookup can fail.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match &self.0 {
            Backend::Socket(socket) => socket.stream.peer_addr(),
            Backend::Closed | Backend::PendingNative(_) => Err(closed()),
            Backend::Native(native) => {
                if !native.connection.is_tcp() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "TCP relay received a datagram upstream",
                    ));
                }
                native.connection.peer_addr()
            }
        }
    }
    pub(super) fn pending_send(&self) -> Option<usize> {
        match &self.0 {
            Backend::Socket(_) | Backend::Closed | Backend::PendingNative(_) => None,
            Backend::Native(native) => match native.write {
                WriteState::Pending(bytes) => Some(bytes),
                _ => None,
            },
        }
    }
    pub(super) fn site_local_tcp_route(&self) -> Option<SiteLocalTcpRoute> {
        match &self.0 {
            Backend::Native(native) => native.connection.site_local_tcp_route(),
            Backend::Socket(_) | Backend::PendingNative(_) | Backend::Closed => None,
        }
    }
    pub(super) fn next_binding_check(&self) -> Option<Instant> {
        match &self.0 {
            Backend::PendingNative(pending) => pending.binding_retry.as_ref().map(|r| r.check_at),
            _ => None,
        }
    }
    /// Start a deferred connection from the relay's successfully opened flow.
    pub(super) fn poll_open(
        &mut self,
        flow: &mut TcpFlow,
        open_until: Instant,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Socket(_) if flow.requires_original_interface() => {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "opened TCP flow requires a native interface",
                )))
            }
            Backend::Socket(_) => Poll::Ready(Ok(())),
            Backend::Closed => Poll::Ready(Err(closed())),
            Backend::PendingNative(pending) => {
                if pending
                    .binding_retry
                    .as_ref()
                    .is_some_and(|retry| Instant::now() < retry.check_at)
                {
                    return Poll::Pending;
                }
                let Some(mut connection) = Connection::try_tcp_with_site_interface(
                    flow,
                    pending.site_interface.as_ref(),
                    Some(open_until.into_std()),
                )?
                else {
                    pending.binding_retry = Some(BindingRetry::after(
                        pending.binding_retry.as_ref(),
                        Instant::now(),
                        open_until,
                    ));
                    return Poll::Pending;
                };
                let result = connection.poll_ready(cx);
                *self = Self::native(connection);
                result
            }
            Backend::Native(native) => native.connection.poll_ready(cx),
        }
    }
    pub(super) fn close(&mut self) {
        match &mut self.0 {
            Backend::Socket(_) | Backend::PendingNative(_) => self.0 = Backend::Closed,
            Backend::Closed => {}
            Backend::Native(native) => {
                native.closing = true;
                native.connection.request_cancel();
                native.read = ReadState::End;
            }
        }
    }
    pub(super) fn poll_retirement(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<ConnectionRetirement>> {
        match &mut self.0 {
            Backend::Socket(_) | Backend::Closed | Backend::PendingNative(_) => Poll::Ready(None),
            Backend::Native(native) => native.connection.poll_retirement(cx).map(Some),
        }
    }
}
impl std::fmt::Debug for TcpUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstream")
            .field(
                "native",
                &matches!(self.0, Backend::PendingNative(_) | Backend::Native(_)),
            )
            .finish_non_exhaustive()
    }
}
impl TcpUpstream {
    /// Lend one bounded chunk for synchronous consumption. An empty slice marks EOF.
    pub(super) fn poll_chunk<T>(
        &mut self,
        cx: &mut Context<'_>,
        maximum: usize,
        consume: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        if maximum == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        match &mut self.0 {
            Backend::Socket(socket) => socket.poll_chunk(cx, maximum, consume),
            Backend::Closed | Backend::PendingNative(_) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.poll_chunk(cx, maximum, consume),
        }
    }
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            Backend::Socket(socket) => Pin::new(&mut socket.stream).poll_write(cx, bytes),
            Backend::Closed | Backend::PendingNative(_) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.poll_write(cx, bytes),
        }
    }
    pub(super) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Socket(socket) => Pin::new(&mut socket.stream).poll_shutdown(cx),
            Backend::Closed | Backend::PendingNative(_) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.poll_shutdown(cx),
        }
    }
}
impl Socket {
    fn poll_chunk<T>(
        &mut self,
        cx: &mut Context<'_>,
        maximum: usize,
        consume: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        let Some(buffer) = &mut self.read_buffer else {
            return Poll::Ready(consume(&[]));
        };
        loop {
            ready!(self.stream.poll_read_ready(cx))?;
            if buffer.len() < maximum {
                let additional = maximum - buffer.len();
                buffer
                    .try_reserve_exact(additional)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                if buffer.capacity() > maximum {
                    return Poll::Ready(Err(io::Error::other(
                        "TCP socket read buffer exceeds configured bound",
                    )));
                }
                buffer.resize(maximum, 0);
            }
            match self.stream.try_read(&mut buffer[..maximum]) {
                Ok(0) => {
                    self.read_buffer = None;
                    return Poll::Ready(consume(&[]));
                }
                Ok(count) => {
                    let bytes = &mut buffer[..count];
                    let result = consume(bytes);
                    bytes.zeroize();
                    return Poll::Ready(result);
                }
                // try_read clears stale readiness; re-register for the next read.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}
impl Native {
    fn poll_chunk<T>(
        &mut self,
        cx: &mut Context<'_>,
        maximum: usize,
        consume: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        if self.closing {
            return Poll::Ready(Err(closed()));
        }
        if matches!(self.read, ReadState::Idle) {
            ready!(poll_admission(
                cx,
                self.connection
                    .begin_receive(maximum.min(MAX_TCP_CHUNK_BYTES)),
                |cx| self.connection.poll_ready(cx),
            ))?;
            self.read = ReadState::Pending;
        }
        if matches!(self.read, ReadState::Pending) {
            // A final data prefix may arrive with an error after the connection
            // has left Ready. Only new reads depend on current readiness.
            let result = ready!(self.connection.poll_receive(cx))
                .unwrap_or_else(|| Err(missing_completion()));
            self.read = match result {
                Ok(received) => {
                    let (bytes, eof, error) = received.into_parts();
                    ReadState::received(bytes, eof, error)
                }
                Err(error) => ReadState::Failed(Some(error)),
            };
            if matches!(self.read, ReadState::Idle) {
                // An empty non-final native result is not EOF.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        self.read.deliver(maximum, consume)
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        if self.closing {
            return Poll::Ready(Err(closed()));
        }
        let count = match self.write {
            WriteState::Idle => {
                if bytes.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let count = bytes.len().min(MAX_TCP_CHUNK_BYTES);
                ready!(poll_admission(
                    cx,
                    self.connection.begin_send(&bytes[..count]),
                    |cx| self.connection.poll_ready(cx),
                ))?;
                self.write = WriteState::Pending(count);
                count
            }
            WriteState::Pending(count) => count,
            _ => return Poll::Ready(Err(closed())),
        };
        self.poll_completion(cx, WriteState::Idle)
            .map(|result| result.map(|()| count))
    }
    fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closing {
            return Poll::Ready(Err(closed()));
        }
        match self.write {
            WriteState::Idle => {
                ready!(poll_admission(cx, self.connection.begin_finish(), |cx| {
                    self.connection.poll_ready(cx)
                }))?;
                self.write = WriteState::Finishing;
            }
            WriteState::Finishing => {}
            WriteState::Finished => return Poll::Ready(Ok(())),
            WriteState::Pending(_) => return Poll::Ready(Err(io::ErrorKind::WouldBlock.into())),
            WriteState::Failed => return Poll::Ready(Err(closed())),
        }
        self.poll_completion(cx, WriteState::Finished)
    }
    fn poll_completion(
        &mut self,
        cx: &mut Context<'_>,
        success: WriteState,
    ) -> Poll<io::Result<()>> {
        let result = match self.connection.poll_send(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(result)) => result,
            Poll::Ready(None) => Err(missing_completion()),
        };
        self.write = if result.is_ok() {
            success
        } else {
            WriteState::Failed
        };
        Poll::Ready(result)
    }
}
/// Only an idle direction submits. WouldBlock leaves its native slot empty;
/// observing readiness then either arms the wait or reports a terminal error.
fn poll_admission(
    cx: &mut Context<'_>,
    result: io::Result<()>,
    poll_ready: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<()>>,
) -> Poll<io::Result<()>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            ready!(poll_ready(cx))?;
            // Readiness recovered between the refusal and registration.
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => Poll::Ready(result),
    }
}
impl ReadState {
    fn received(bytes: Zeroizing<Vec<u8>>, eof: bool, error: Option<io::Error>) -> Self {
        let after = match error {
            Some(error) => ReadEnd::Error(error),
            None if eof => ReadEnd::Eof,
            None => ReadEnd::More,
        };
        if bytes.is_empty() {
            after.into()
        } else {
            Self::Buffered(Received {
                bytes,
                read: 0,
                after,
            })
        }
    }
    fn deliver<T>(
        &mut self,
        maximum: usize,
        consume: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        match self {
            Self::Buffered(chunk) => {
                let remaining = &chunk.bytes[chunk.read..];
                let count = maximum.min(remaining.len());
                let result = consume(&remaining[..count]);
                chunk.read += count;
                if chunk.read == chunk.bytes.len() {
                    *self = std::mem::replace(&mut chunk.after, ReadEnd::More).into();
                }
                Poll::Ready(result)
            }
            Self::End => Poll::Ready(consume(&[])),
            Self::Failed(error) => Poll::Ready(Err(error.take().unwrap_or_else(closed))),
            Self::Idle | Self::Pending => Poll::Pending,
        }
    }
}
impl Drop for TcpUpstream {
    fn drop(&mut self) {
        self.close();
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "original TCP upstream closed")
}
fn missing_completion() -> io::Error {
    io::Error::other("original Network.framework operation lost its completion")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_observations_back_off_without_extending_the_open_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(1);
        let mut now = start;
        let mut previous = None;
        let mut samples = 0;
        while now < deadline {
            let next = BindingRetry::after(previous.as_ref(), now, deadline);
            assert!(next.check_at > now);
            assert!(next.interval <= BindingRetry::MAX_INTERVAL);
            if let Some(previous) = &previous {
                assert!(next.interval >= previous.interval);
            }
            samples += 1;
            now = next.check_at;
            previous = Some(next);
        }
        assert_eq!(now, deadline);
        assert!(samples < 10);
    }

    #[test]
    fn refused_admission_waits_for_recovery_or_returns_the_native_failure() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            task::{Wake, Waker},
        };

        struct Woken(AtomicBool);
        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(&waker);
        let refused = || Err(io::ErrorKind::WouldBlock.into());
        assert!(poll_admission(&mut cx, refused(), |_| Poll::Pending).is_pending());
        assert!(!woken.0.load(Ordering::Relaxed));
        assert!(poll_admission(&mut cx, refused(), |_| Poll::Ready(Ok(()))).is_pending());
        assert!(woken.0.swap(false, Ordering::Relaxed));
        assert!(matches!(
            poll_admission(&mut cx, refused(), |_| {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset
        ));
        assert!(matches!(
            poll_admission(&mut cx, Ok(()), |_| Poll::Pending),
            Poll::Ready(Ok(()))
        ));
        assert!(!woken.0.load(Ordering::Relaxed));
    }

    #[test]
    fn a_failed_receive_delivers_its_retained_prefix_before_the_error() -> io::Result<()> {
        let bytes = Zeroizing::new(b"abc".to_vec());
        let original = bytes.as_ptr();
        let mut read =
            ReadState::received(bytes, true, Some(io::ErrorKind::ConnectionReset.into()));
        for (offset, expected) in [(0, b"ab".as_slice()), (2, b"c".as_slice())] {
            match read.deliver(2, |chunk| {
                Ok(chunk == expected && chunk.as_ptr() == original.wrapping_add(offset))
            }) {
                Poll::Ready(Ok(true)) => {}
                _ => {
                    return Err(io::Error::other(
                        "received prefix was copied, lost or reordered",
                    ));
                }
            }
        }
        match read.deliver(2, |_| Ok(())) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => Ok(()),
            _ => Err(io::Error::other("the terminal receive error was lost")),
        }
    }
}
