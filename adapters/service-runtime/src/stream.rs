//! Shared owned official service streams; framing is identical on Unix and TCP.
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

#[cfg(any(unix, windows))]
use crate::local::Stream as UnixStream;

pub(crate) enum Stream {
    #[cfg(any(unix, windows))]
    Unix(UnixStream),
    Tcp(TcpStream),
}
// EINTR transfers no bytes. Preserve the caller's original cursor and deadline,
// schedule another poll, and yield instead of spinning under a signal storm.
pub(crate) fn retry_interrupted<T>(
    result: Poll<io::Result<T>>,
    cx: &Context<'_>,
) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => result,
    }
}
impl Stream {
    pub(crate) fn poll_has_input(&self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut byte = [std::mem::MaybeUninit::uninit()];
        let result = match self {
            #[cfg(unix)]
            Self::Unix(s) => poll_unix_peek(s, cx, &mut byte),
            #[cfg(windows)]
            Self::Unix(s) => s.poll_peek(cx, &mut ReadBuf::uninit(&mut byte)),
            Self::Tcp(s) => s.poll_peek(cx, &mut ReadBuf::uninit(&mut byte)),
        };
        retry_interrupted(result, cx).map_ok(|count| count != 0)
    }
    pub(crate) fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => s.poll_write_ready(cx),
            Self::Tcp(s) => s.poll_write_ready(cx),
        }
    }
    pub(crate) fn try_write_vectored(&self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match self {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => s.try_write_vectored(slices),
            Self::Tcp(s) => s.try_write_vectored(slices),
        }
    }
    pub(crate) fn try_write(&self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => s.try_write(bytes),
            Self::Tcp(s) => s.try_write(bytes),
        }
    }

    /// Prepare the write only when the original stream is writable. After a
    /// stale readiness hint, rearm the reactor before returning Pending.
    /// The callback must use this stream's `try_write` or `try_write_vectored`
    /// so `WouldBlock` clears the observed readiness.
    pub(crate) fn poll_send(
        &self,
        cx: &mut Context<'_>,
        mut write: impl FnMut(&Self) -> io::Result<usize>,
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(retry_interrupted(self.poll_write_ready(cx), cx))?;
            match write(self) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                result => return retry_interrupted(Poll::Ready(result), cx),
            }
        }
    }
}

#[cfg(unix)]
fn poll_unix_peek(
    stream: &UnixStream,
    cx: &mut Context<'_>,
    byte: &mut [std::mem::MaybeUninit<u8>; 1],
) -> Poll<io::Result<usize>> {
    loop {
        std::task::ready!(stream.poll_read_ready(cx))?;
        match stream.try_io(tokio::io::Interest::READABLE, || {
            socket2::SockRef::from(stream).peek(byte)
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            result => return Poll::Ready(result),
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = match self.get_mut() {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        };
        retry_interrupted(result, cx)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |stream| stream.try_write(buf))
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.poll_send(cx, |stream| stream.try_write_vectored(slices))
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => s.is_write_vectored(),
            Self::Tcp(s) => s.is_write_vectored(),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(any(unix, windows))]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
