//! Closed upstream choices; native provider traffic uses Network.framework.
use gnunet_native::dns_proxy::{Connection, ConnectionRetirement, MAX_DATAGRAM_BYTES, TcpFlow};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{io::AsyncWrite, net::TcpStream};
use zeroize::{Zeroize, Zeroizing};

/// A qualified original connected socket or native provider connection.
/// Socket construction does not establish provider recursion exclusion.
pub struct TcpUpstream(Backend);
enum Backend {
    Socket(Option<Socket>),
    Native(Box<Native>),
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
    /// Adopt a connected socket qualified by the caller for this deployment.
    pub fn socket(stream: TcpStream) -> Self {
        Self(Backend::Socket(Some(Socket {
            stream,
            read_buffer: Some(Zeroizing::default()),
        })))
    }
    /// Adopt the original Network.framework TCP connection for provider traffic.
    pub fn native(connection: Connection) -> Self {
        Self(Backend::Native(Box::new(Native {
            connection,
            read: ReadState::Idle,
            write: WriteState::Idle,
            closing: false,
        })))
    }
    /// Native connections retain the exact original flow and SDK endpoint.
    /// An explicitly supplied socket instead needs a numeric endpoint match.
    pub(super) fn matches_flow(&self, flow: &TcpFlow) -> io::Result<bool> {
        match &self.0 {
            Backend::Socket(Some(socket)) => Ok(super::same_endpoint(
                flow.remote_addr()?,
                socket.stream.peer_addr()?,
            )),
            Backend::Socket(None) => Err(closed()),
            Backend::Native(native) => Ok(native.connection.matches_tcp_flow(flow)),
        }
    }
    /// Original peer observations, preserving native scoped address identity.
    /// # Errors
    /// A supplied socket's original native peer lookup can fail.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match &self.0 {
            Backend::Socket(Some(socket)) => socket.stream.peer_addr(),
            Backend::Socket(None) => Err(closed()),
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
            Backend::Socket(_) => None,
            Backend::Native(native) => match native.write {
                WriteState::Pending(bytes) => Some(bytes),
                _ => None,
            },
        }
    }
    pub(super) fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Socket(Some(_)) => Poll::Ready(Ok(())),
            Backend::Socket(None) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.connection.poll_ready(cx),
        }
    }
    pub(super) fn close(&mut self) {
        match &mut self.0 {
            Backend::Socket(stream) => {
                *stream = None;
            }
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
            Backend::Socket(_) => Poll::Ready(None),
            Backend::Native(native) => native.connection.poll_retirement(cx).map(Some),
        }
    }
}
impl std::fmt::Debug for TcpUpstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstream")
            .field("native", &matches!(self.0, Backend::Native(_)))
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
            Backend::Socket(Some(socket)) => socket.poll_chunk(cx, maximum, consume),
            Backend::Socket(None) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.poll_chunk(cx, maximum, consume),
        }
    }
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            Backend::Socket(Some(socket)) => Pin::new(&mut socket.stream).poll_write(cx, bytes),
            Backend::Socket(None) => Poll::Ready(Err(closed())),
            Backend::Native(native) => native.poll_write(cx, bytes),
        }
    }
    pub(super) fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            Backend::Socket(Some(socket)) => Pin::new(&mut socket.stream).poll_shutdown(cx),
            Backend::Socket(None) => Poll::Ready(Err(closed())),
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
            ready!(self.connection.poll_ready(cx))?;
            self.connection
                .begin_receive(maximum.min(MAX_DATAGRAM_BYTES))?;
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
                    ReadState::received(Zeroizing::new(bytes), eof, error)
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
                match self.connection.poll_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result?,
                }
                let count = bytes.len().min(MAX_DATAGRAM_BYTES);
                self.connection.begin_send(&bytes[..count])?;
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
                match self.connection.poll_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result?,
                }
                self.connection.begin_finish()?;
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
