//! Bounded TCP pass-through on original native flows and caller-owned upstreams.
use gnunet_apple_dns_proxy::{FlowId, SiteLocalTcpRoute, TcpFlow, TcpRetirement};
use std::{
    future::{Future, poll_fn},
    io,
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;
mod pool;
mod transfer;
mod upstream;
pub use pool::{RelayPool, RelayPoolProgress};
pub use upstream::TcpUpstream;

pub use gnunet_dns_config::flows::RelayLimits;
/// Refused relay creation retains both original resources for explicit cleanup.
#[derive(Debug)]
pub struct RejectedRelay {
    /// Actual pre-admission failure.
    pub error: io::Error,
    /// Original unopened native flow.
    pub flow: TcpFlow,
    /// Original supplied connected upstream.
    pub upstream: TcpUpstream,
}
/// Whether a site-local relay reached its one native upstream submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteLocalTcpRelay {
    /// The flow ended before submitting an upstream.
    NotStarted,
    /// The submitted upstream required this interface, whether or not it connected.
    Started(SiteLocalTcpRoute),
}

/// Local byte observations and independent native callback retirement.
#[derive(Debug, Default)]
pub struct RelayReport {
    /// Bytes accepted by the original upstream socket; no remote receipt implied.
    pub application_to_upstream: u64,
    /// Bytes accepted by the native flow write callback, including late completion.
    pub upstream_to_application: u64,
    /// Native upstream send admitted at local stop; its acceptance remains unknown.
    pub abandoned_upstream_send: Option<usize>,
    /// Application write still awaiting its original callback at local stop.
    pub abandoned_application_write: Option<usize>,
    /// Original application write later completed successfully after stop/deadline.
    pub late_application_write_accepted: bool,
    /// Observed original application EOF.
    pub application_eof: bool,
    /// Observed original upstream EOF.
    pub upstream_eof: bool,
    /// First I/O/deadline error, retained through callback retirement.
    pub first_error: Option<io::Error>,
    /// Site-local route disposition, captured when consuming the relay.
    pub site_local_tcp: Option<SiteLocalTcpRelay>,
    /// Original native callback loans actually retired; SDK close returns void.
    pub retirement: Option<TcpRetirement>,
    /// Original native upstream cancellation and callback loans actually retired.
    pub upstream_retirement: Option<gnunet_apple_dns_proxy::ConnectionRetirement>,
}
/// A caller wait ending leaves all original operations unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayProgress {
    /// One original local operation progressed.
    Activity,
    /// Only the caller's wait ended.
    WaitDeadline,
    /// Both flow directions closed and original callback loans retired.
    Stopped,
}
struct ApplicationDelivery {
    bytes: Zeroizing<Vec<u8>>,
    written: usize,
    until: Instant,
}
impl ApplicationDelivery {
    fn poll_write(
        &mut self,
        maximum: usize,
        write: impl FnOnce(&[u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let remaining = &self.bytes[self.written..];
        let window = &remaining[..remaining.len().min(maximum)];
        let count = ready!(write(window))?;
        if count == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if count > window.len() {
            return Poll::Ready(Err(io::Error::other("TCP write exceeded offered bytes")));
        }
        self.written += count;
        Poll::Ready(Ok(count))
    }

    fn is_drained(&self) -> bool {
        self.written == self.bytes.len()
    }
}

#[derive(Clone, Copy)]
struct ApplicationWrite {
    bytes: NonZeroUsize,
    until: Instant,
}
#[derive(Clone, Copy, Debug)]
enum Opening {
    Application,
    Upstream,
}
#[derive(Clone, Copy, Debug)]
enum Phase {
    Opening(Opening, Instant),
    Transferring { idle_until: Instant },
}
impl Phase {
    fn opening(now: Instant, limits: RelayLimits) -> Self {
        Self::Opening(Opening::Application, now + limits.open_timeout)
    }
    fn transferring(now: Instant, limits: RelayLimits) -> Self {
        Self::Transferring {
            idle_until: now + limits.idle_timeout,
        }
    }
    fn deadline(self) -> Instant {
        match self {
            Self::Opening(_, until) | Self::Transferring { idle_until: until } => until,
        }
    }
}
/// One native application TCP flow bridged without parsing or rewriting bytes.
/// The supplied upstream must target the original remote endpoint and be
/// independently qualified for provider recursion exclusion. A socket is
/// already connected; native connection readiness shares the flow-open bound.
/// This constructor neither opens a connection nor installs native policy.
pub struct TcpRelay {
    flow: TcpFlow,
    upstream: TcpUpstream,
    limits: RelayLimits,
    phase: Phase,
    from_flow: Option<ApplicationDelivery>,
    reading_flow: bool,
    application_write: Option<ApplicationWrite>,
    upstream_half_closed: bool,
    shutdown_until: Option<Instant>,
    closing: bool,
    stopped: bool,
    flow_retired: bool,
    upstream_retired: bool,
    turn: bool,
    timer: Pin<Box<Sleep>>,
    report: RelayReport,
}
impl std::fmt::Debug for TcpRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpRelay")
            .field("flow", &self.flow.id())
            .field("phase", &self.phase)
            .field("closing", &self.closing)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}
impl TcpRelay {
    /// Adopt an explicitly supplied upstream matching the original remote peer.
    ///
    /// # Errors
    /// Returns both owners on wrong peer/zone, invalid bounds or open refusal.
    ///
    /// # Panics
    /// Requires an entered Tokio runtime with time enabled.
    #[expect(
        clippy::result_large_err,
        reason = "Pre-admission errors preserve original flow and socket owners without another allocation"
    )]
    pub fn new(
        mut flow: TcpFlow,
        upstream: TcpUpstream,
        limits: RelayLimits,
    ) -> Result<Self, RejectedRelay> {
        let now = Instant::now();
        let prepared = (|| {
            let limits = limits.validate(now.into_std())?;
            if !upstream.matches_flow(&flow)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TCP upstream does not belong to the original flow or endpoint",
                ));
            }
            flow.begin_open()?;
            Ok(limits)
        })();
        let limits = match prepared {
            Ok(parts) => parts,
            Err(error) => {
                return Err(RejectedRelay {
                    error,
                    flow,
                    upstream,
                });
            }
        };
        Ok(Self {
            flow,
            upstream,
            limits,
            phase: Phase::opening(now, limits),
            from_flow: None,
            reading_flow: false,
            application_write: None,
            upstream_half_closed: false,
            shutdown_until: None,
            closing: false,
            stopped: false,
            flow_retired: false,
            upstream_retired: false,
            turn: false,
            timer: Box::pin(tokio::time::sleep_until(now)),
            report: RelayReport::default(),
        })
    }
    /// Original non-reused native flow identity.
    pub fn id(&self) -> FlowId {
        self.flow.id()
    }
    /// Current observations; missing retirement is explicitly unconfirmed.
    pub const fn report(&self) -> &RelayReport {
        &self.report
    }
    /// Stop admission and retain native callback loans for subsequent polling.
    pub fn close(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.report.abandoned_upstream_send = self.upstream.pending_send();
        self.report.abandoned_application_write =
            self.application_write.map(|write| write.bytes.get());
        self.flow.request_close();
        self.upstream.close();
        self.from_flow = None;
    }
    /// Retain current observations without waiting or certifying native close.
    pub fn into_report(mut self) -> RelayReport {
        self.close();
        self.report.site_local_tcp = self.flow.is_site_local().then(|| {
            self.upstream
                .site_local_tcp_route()
                .map_or(SiteLocalTcpRelay::NotStarted, SiteLocalTcpRelay::Started)
        });
        std::mem::take(&mut self.report)
    }
    fn fail(&mut self, error: io::Error) {
        if self.report.first_error.is_none() {
            self.flow.abort(&error);
            self.report.first_error = Some(error);
        }
        self.close();
    }
    fn activity(&mut self) {
        self.phase = Phase::transferring(Instant::now(), self.limits);
    }
    /// Drive the same operations after canceled waits; no task is spawned.
    pub async fn drive(&mut self, until: Option<Instant>) -> RelayProgress {
        poll_fn(|cx| self.poll(cx, until)).await
    }
    /// Poll original open, duplex byte transfer, half-close and callback retirement.
    pub fn poll(&mut self, cx: &mut Context<'_>, until: Option<Instant>) -> Poll<RelayProgress> {
        if self.stopped {
            return Poll::Ready(RelayProgress::Stopped);
        }
        let result = self.step(cx);
        if let Err(error) = result {
            self.fail(error);
            return Poll::Ready(RelayProgress::Activity);
        }
        if self.stopped {
            return Poll::Ready(RelayProgress::Stopped);
        }
        if matches!(result, Ok(true)) {
            return Poll::Ready(RelayProgress::Activity);
        }
        let now = Instant::now();
        if until.is_some_and(|until| now >= until) {
            return Poll::Ready(RelayProgress::WaitDeadline);
        }
        let wake = if self.closing {
            until
        } else {
            [
                Some(self.phase.deadline()),
                self.upstream.next_binding_check(),
                self.application_write.map(|write| write.until),
                self.shutdown_until,
                self.from_flow.as_ref().map(|chunk| chunk.until),
                until,
            ]
            .into_iter()
            .flatten()
            .min()
        };
        if let Some(wake) = wake {
            self.timer.as_mut().reset(wake);
            if self.timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
}
impl Drop for TcpRelay {
    fn drop(&mut self) {
        self.close();
    }
}
fn same_endpoint(original: std::net::SocketAddr, actual: std::net::SocketAddr) -> bool {
    match (original, actual) {
        (std::net::SocketAddr::V4(a), std::net::SocketAddr::V4(b)) => a == b,
        (std::net::SocketAddr::V6(a), std::net::SocketAddr::V6(b)) => {
            a.ip() == b.ip() && a.port() == b.port() && a.scope_id() == b.scope_id()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests;
