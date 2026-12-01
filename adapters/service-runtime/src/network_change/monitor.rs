//! One original native network-change owner and coalesced rescan hints.
use std::{
    io,
    task::{Context, Poll},
};

#[path = "recovery.rs"]
mod recovery;
pub use recovery::{RouteEvent, RouteMonitor};

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[path = "bsd.rs"]
mod socket;
// OpenHarmony standard-system targets use target_os="linux".
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux.rs"]
mod socket;
#[cfg(unix)]
use socket::Source;

#[cfg(windows)]
use gnunet_native::network_change::RouteNotifications as Source;

pub(super) fn unavailable(error: &io::Error) -> bool {
    #[cfg(unix)]
    if gnunet_native::network::socket_family_unavailable(error)
        || matches!(
            error.raw_os_error(),
            Some(libc::EPFNOSUPPORT | libc::ESOCKTNOSUPPORT | libc::ENOSYS),
        )
    {
        return true;
    }
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    )
}

pub(super) fn retryable_subscription(error: &io::Error) -> bool {
    // A Windows error wrapping partial registration and failed cancellation
    // must not retry, since the original callback context might still be live.
    error.kind() != io::ErrorKind::PermissionDenied
        && (gnunet_native::network::is_fatal_family_probe(error)
            || matches!(
                error.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
            ))
}

impl recovery::Subscription for Source {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(unix)]
        return poll_socket(self, cx);
        #[cfg(windows)]
        Source::poll_changed(self, cx)
    }

    fn close(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        return Ok(());
        #[cfg(windows)]
        Source::close(self)
    }
}

#[cfg(unix)]
fn poll_socket(source: &mut Source, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    const RECEIVE_QUANTUM: usize = 16;
    let mut changed = false;
    for _ in 0..RECEIVE_QUANTUM {
        match source.poll_receive(cx) {
            Poll::Ready(Ok(hint)) => changed |= hint,
            Poll::Ready(Err(error)) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                changed = true
            }
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending if changed => return Poll::Ready(Ok(())),
            Poll::Pending => return Poll::Pending,
        }
    }
    // A busy source gets another bounded turn without withholding its hint.
    cx.waker().wake_by_ref();
    if changed {
        Poll::Ready(Ok(()))
    } else {
        Poll::Pending
    }
}
