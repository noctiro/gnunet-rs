//! Shared listener references and service policy; no client or protocol engine.
use crate::acl::AccessPolicy;
#[cfg(any(unix, windows))]
use crate::local::Listener as UnixListener;
use std::{
    net::SocketAddr,
    task::{Context, Poll},
};
use tokio::net::TcpListener;

/// One caller-owned listening socket; no network protocol is added by this host.
#[derive(Clone, Copy, Debug)]
pub enum Listener<'a> {
    /// Local Unix-domain stream listener.
    #[cfg(any(unix, windows))]
    Unix(&'a UnixListener),
    /// Official plain TCP service IPC listener.
    Tcp(&'a TcpListener),
}
impl Listener<'_> {
    /// Nonconsuming current accept-backlog/exceptional events. No connection is
    /// accepted and no service demand or listener ownership is manufactured.
    #[cfg(any(unix, windows))]
    pub fn level_readiness(self) -> std::io::Result<Option<crate::readiness::SocketEvents>> {
        #[cfg(unix)]
        let original = match self {
            Self::Unix(listener) => std::os::fd::AsFd::as_fd(listener),
            Self::Tcp(listener) => std::os::fd::AsFd::as_fd(listener),
        };
        #[cfg(windows)]
        let original = match self {
            Self::Unix(listener) => std::os::windows::io::AsSocket::as_socket(listener),
            Self::Tcp(listener) => std::os::windows::io::AsSocket::as_socket(listener),
        };
        gnunet_native::network::socket_readiness(
            original,
            crate::readiness::SocketInterest::Readable,
        )
    }
}
/// Remote transport address observed on the original socket before core admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAddress {
    /// Local Unix-domain peer, without an address-based identity.
    Unix,
    /// IPv4 or IPv6 TCP peer, including its OS source port.
    Tcp(SocketAddr),
}
/// Official service shutdown lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum ShutdownMode {
    /// Stop all existing clients immediately when shutdown is requested.
    #[default]
    Immediate,
    /// Stop accepting and drain non-monitor clients before closing WATCH peers.
    Soft,
}
/// Service-level policies independent of explicit memory/connection capacities.
#[derive(Clone, Debug, Default)]
pub struct ServiceOptions {
    /// IPv4/IPv6 address policies; Unix remains filesystem-controlled.
    pub access: AccessPolicy,
    /// Ignore unknown message types when true. Malformed known requests still fail.
    pub tolerant: bool,
    /// Reference service lifetime after a shutdown request.
    pub shutdown: ShutdownMode,
}

/// Cooperative scheduling for services that return one bounded activity per turn.
/// Keep this on the service, not on a cancellable wait or an individual peer.
#[derive(Default)]
pub struct ActivityBudget {
    consecutive: u8,
}

impl ActivityBudget {
    /// Admit a turn or yield once after eight consecutive activities. A yield
    /// schedules another poll without relying on any socket or timer wake.
    pub fn poll_turn(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.consecutive == 8 {
            self.reset();
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.consecutive += 1;
        Poll::Ready(())
    }

    /// End a run when an admitted turn waits or returns without activity.
    pub fn reset(&mut self) {
        self.consecutive = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn only_consecutive_turns_trigger_a_single_cooperative_wake() {
        let wakes = Arc::new(Counter::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut context = Context::from_waker(&waker);
        let mut budget = ActivityBudget::default();
        for _ in 0..8 {
            assert!(budget.poll_turn(&mut context).is_ready());
        }
        budget.reset();
        for _ in 0..8 {
            assert!(budget.poll_turn(&mut context).is_ready());
        }
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert!(budget.poll_turn(&mut context).is_pending());
        assert!(budget.poll_turn(&mut context).is_ready());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    }
}
