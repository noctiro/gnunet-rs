//! Bounded Network.framework upstream connections driven by their original owner.
use super::{
    MAX_TCP_CHUNK_BYTES, SiteLocalTcpRoute, TcpFlow,
    callback::{Callback, thread_safe},
    lifetime::{self, Pending},
    limits::MAX_DATAGRAM_BYTES,
    provider::{ProviderLease, Session},
    tcp::UpstreamStart,
};
use crate::SiteLocalInterface;
use block2::RcBlock;
use std::{
    convert::Infallible,
    fmt, io,
    marker::PhantomData,
    net::SocketAddr,
    ops::ControlFlow,
    rc::Rc,
    task::{Context, Poll},
    time::Instant,
};
use zeroize::Zeroizing;
#[expect(
    unsafe_code,
    reason = "Typed Network/libdispatch C ABI isolates retained native objects and callback-borrowed data"
)]
pub(super) mod sdk;
mod state;
mod target;
use target::Target;
#[cfg(test)]
mod tests;

#[derive(Clone)]
struct Loans {
    connection: sdk::Object,
    _queue: sdk::Dispatch,
    _provider: Option<ProviderLease>,
}

/// One bounded received fragment or datagram with its original completion facts.
pub struct Received {
    bytes: Zeroizing<Vec<u8>>,
    end: bool,
    error: Option<io::Error>,
}
impl fmt::Debug for Received {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionReceived")
            .field("bytes", &self.bytes.len())
            .field("end", &self.end)
            .field("error", &self.error)
            .finish()
    }
}
impl Received {
    /// Exact original bytes; a native error can accompany a nonempty prefix.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Transfer zeroizing bytes, TCP final-context EOF and optional native error.
    /// Process any bytes before the error.
    pub fn into_parts(self) -> (Zeroizing<Vec<u8>>, bool, Option<io::Error>) {
        (self.bytes, self.end, self.error)
    }
}
/// Final cancellation and callback-loan disposal of an original connection.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionRetirement {
    cancelled: bool,
    failed_operations: usize,
}
impl ConnectionRetirement {
    /// Whether cancellation was unconfirmed or an operation failed before stop.
    pub const fn has_failure(&self) -> bool {
        !self.cancelled || self.failed_operations != 0
    }
    /// Final Network.framework cancelled state was actually observed.
    pub const fn cancellation_observed(&self) -> bool {
        self.cancelled
    }
}
/// Original upstream connection with one send and one receive in flight.
/// This is neither Send nor Sync; SDK callbacks retain independent native loans.
pub struct Connection {
    loans: Loans,
    watches: state::Watches,
    target: Target,
    sending: Option<Pending<()>>,
    receiving: Option<Pending<Received>>,
    closing: bool,
    write_finished: bool,
    read_finished: bool,
    failures: usize,
    _thread: PhantomData<Rc<()>>,
}
impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkConnection")
            .field("tcp", &self.is_tcp())
            .field("closing", &self.closing)
            .finish_non_exhaustive()
    }
}
impl Connection {
    /// Start the opened flow's upstream TCP connection to its original native endpoint.
    /// A managed flow reserves a connection in its own provider session.
    /// An app-bound flow must already expose its original interface.
    /// Only one upstream is submitted for the flow.
    /// If preparation or submission fails, the original flow closes with that error.
    ///
    /// # Errors
    /// Refuses a flow whose opening has not successfully completed, a closed
    /// flow, a second upstream, a stopped or full provider session, or a
    /// missing or conflicting required interface, or failed native allocation.
    pub fn tcp(flow: &mut TcpFlow) -> io::Result<Self> {
        Self::tcp_with_site_interface(flow, None, None)
    }
    /// Start TCP to the original endpoint, with a default site interface for
    /// unbound IPv6 site-local peers without a native interface or explicit scope.
    /// `start_before` limits native submission, including time spent resolving
    /// the interface and preparing the connection.
    ///
    /// # Errors
    /// In addition to [`Self::tcp`] errors, refuses an unavailable default
    /// when that default is needed for the route, or an expired start deadline.
    pub fn tcp_with_site_interface(
        flow: &mut TcpFlow,
        site_interface: Option<&SiteLocalInterface>,
        start_before: Option<Instant>,
    ) -> io::Result<Self> {
        match Self::try_tcp_with_site_interface(flow, site_interface, start_before)? {
            Some(connection) => Ok(connection),
            None => {
                let error = io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TCP flow requires its original network interface",
                );
                flow.abort(&error);
                Err(error)
            }
        }
    }
    /// Start TCP when the original route is available.
    ///
    /// Returns `Ok(None)` only for a flow reported as app-bound
    /// whose original interface has not yet been exposed. No interface is set
    /// and no upstream has been submitted. The same open flow may be retried.
    /// Callers should wait between observations and keep the original deadline.
    ///
    /// # Errors
    /// Refuses the other conditions documented by [`Self::tcp_with_site_interface`].
    pub fn try_tcp_with_site_interface(
        flow: &mut TcpFlow,
        site_interface: Option<&SiteLocalInterface>,
        start_before: Option<Instant>,
    ) -> io::Result<Option<Self>> {
        check_start_deadline(start_before)?;
        let id = flow.id();
        flow.start_upstream(site_interface, |route| {
            check_start_deadline(start_before)?;
            let lease = route.reserve_connection()?;
            let endpoint = route.endpoint().clone();
            let owners = sdk::prepare_tcp(&route)?;
            let submission = Self::start(owners, lease, || {
                let binding = route.check_before_start()?;
                check_start_deadline(start_before)?;
                Ok(match binding {
                    Some(binding) => ControlFlow::Break(binding),
                    None => ControlFlow::Continue(Target::Tcp {
                        flow: id,
                        endpoint,
                        site_route: route.commit(),
                    }),
                })
            })?;
            Ok(match submission {
                ControlFlow::Continue(connection) => UpstreamStart::Started(connection),
                ControlFlow::Break(binding) => UpstreamStart::BindingAppeared(binding),
            })
        })
    }
    /// Start plain UDP to one numeric unicast peer, preserving its native IPv6 zone.
    /// # Errors
    /// Refuses an invalid reply source, zero port, absent required zone or native allocation failure.
    pub fn udp(peer: SocketAddr) -> io::Result<Self> {
        Self::udp_owned(peer, None)
    }
    /// Start numeric UDP with a new connection reservation in this session.
    ///
    /// # Errors
    /// Refuses an invalid endpoint or a stopped or full session before native
    /// startup, and preserves native allocation failures.
    pub fn udp_in_provider(peer: SocketAddr, session: &Session) -> io::Result<Self> {
        Self::udp_owned(peer, Some(session))
    }
    fn udp_owned(peer: SocketAddr, session: Option<&Session>) -> io::Result<Self> {
        let peer = qualify_udp_peer(peer)?;
        let lease = session.map(Session::lease).transpose()?;
        let endpoint = sdk::numeric_endpoint(peer)?;
        let owners = sdk::create_udp(&endpoint)?;
        let ControlFlow::Continue(connection) = Self::start(owners, lease, || {
            Ok(ControlFlow::<Infallible, _>::Continue(Target::Udp(peer)))
        })?;
        Ok(connection)
    }
    fn start<Reselect>(
        (connection, queue): (sdk::Object, sdk::Dispatch),
        lease: Option<ProviderLease>,
        choose_target: impl FnOnce() -> io::Result<ControlFlow<Reselect, Target>>,
    ) -> io::Result<ControlFlow<Reselect, Self>> {
        let loans = Loans {
            connection,
            _queue: queue,
            _provider: lease,
        };
        let (watches, registration) = state::register(&loans);
        let target = match choose_target()? {
            ControlFlow::Continue(target) => target,
            ControlFlow::Break(reselect) => return Ok(ControlFlow::Break(reselect)),
        };
        registration.submit();
        Ok(ControlFlow::Continue(Self {
            loans,
            watches,
            target,
            sending: None,
            receiving: None,
            closing: false,
            write_finished: false,
            read_finished: false,
            failures: 0,
            _thread: PhantomData,
        }))
    }
    /// Numeric observation of the original target, never a resolution fallback.
    /// # Errors
    /// A host/service or another opaque native endpoint has no socket address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.target.peer_addr()
    }
    /// Whether TCP was constructed from this exact non-reused native flow.
    /// Equal numeric addresses or another flow cannot establish this binding.
    pub fn matches_tcp_flow(&self, flow: &TcpFlow) -> bool {
        self.target.matches_tcp_flow(flow)
    }
    /// Whether this original connection provides an ordered TCP byte stream.
    pub const fn is_tcp(&self) -> bool {
        self.target.is_tcp()
    }
    /// Site-local interface required for this upstream, when applicable.
    pub const fn site_local_tcp_route(&self) -> Option<SiteLocalTcpRoute> {
        self.target.site_local_tcp_route()
    }
    /// Observe readiness without resetting native setup or extending any deadline.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closing {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        self.watches.poll_ready(cx)
    }
    fn require_ready(&self) -> io::Result<()> {
        if self.closing || self.watches.state.ended() {
            return Err(self
                .watches
                .state
                .error()
                .unwrap_or_else(|| io::ErrorKind::NotConnected.into()));
        }
        if !self.watches.state.ready() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
    /// Synchronously copy one bounded body, then submit one original native send.
    /// # Errors
    /// Refuses state/capacity before submission; the borrowed input remains unchanged.
    pub fn begin_send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send(bytes, false)
    }
    /// Submit TCP FIN after earlier sends, using the same original send slot.
    /// # Errors
    /// Refuses UDP, duplicate finish and any occupied or unavailable send slot.
    pub fn begin_finish(&mut self) -> io::Result<()> {
        if !self.is_tcp() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.send(&[], true)
    }
    fn send(&mut self, bytes: &[u8], finish: bool) -> io::Result<()> {
        self.require_ready()?;
        if self.sending.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.write_finished {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if bytes.len() > self.max_transfer_bytes() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let data = sdk::copy_data(bytes)?;
        let (pending, publisher, disposed) = lifetime::reserve();
        let callback = Callback::new(
            publisher,
            (self.loans.clone(), data.clone()),
            disposed,
            self.loans._provider.clone(),
        );
        let block = RcBlock::new(thread_safe(move |error| {
            callback
                .invoke(|_| sdk::failure(error).map_or(Ok(()), |failure| Err(failure.into_error())))
        }));
        self.sending = Some(pending);
        self.write_finished = finish;
        sdk::send(&self.loans.connection, &data, finish, &block);
        Ok(())
    }
    /// Observe one send only after its callback-owned arguments were released.
    pub fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<()>>> {
        poll_slot(&mut self.sending, cx, self.closing, &mut self.failures)
    }
    /// Reserve one bounded stream receive or whole UDP message receive.
    /// # Errors
    /// Refuses invalid bounds, read EOF, unavailable state and an existing read.
    #[expect(
        unsafe_code,
        reason = "The Network receive callback lends the original dispatch data until it returns"
    )]
    pub fn begin_receive(&mut self, maximum: usize) -> io::Result<()> {
        self.require_ready()?;
        if !(1..=self.max_transfer_bytes()).contains(&maximum) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.read_finished {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if self.receiving.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let (pending, publisher, disposed) = lifetime::reserve();
        let callback = Callback::new(
            publisher,
            self.loans.clone(),
            disposed,
            self.loans._provider.clone(),
        );
        let datagram = !self.is_tcp();
        let block = RcBlock::new(thread_safe(
            move |data, context, complete: sdk::CBool, error| {
                callback.invoke(|_| {
                    if datagram && !complete.get() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "incomplete upstream datagram",
                        ));
                    }
                    // SAFETY: This is the live dispatch data of this receive callback.
                    let bytes = unsafe { sdk::content(data, maximum) }?;
                    Ok(Received {
                        bytes,
                        end: !datagram && complete.get() && sdk::final_context(context),
                        error: sdk::failure(error).map(sdk::Failure::into_error),
                    })
                })
            },
        ));
        self.receiving = Some(pending);
        sdk::receive(&self.loans.connection, maximum as u32, datagram, &block);
        Ok(())
    }

    fn max_transfer_bytes(&self) -> usize {
        if self.is_tcp() {
            MAX_TCP_CHUNK_BYTES
        } else {
            MAX_DATAGRAM_BYTES
        }
    }
    /// Observe exact received bytes before any accompanying native read error.
    pub fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Received>>> {
        let result = poll_slot(&mut self.receiving, cx, self.closing, &mut self.failures);
        if let Poll::Ready(Some(Ok(received))) = &result {
            self.read_finished |= received.end || received.error.is_some();
            if received.error.is_some() && !self.closing {
                self.failures = self.failures.saturating_add(1);
            }
        }
        result
    }
    /// Stop admission and request native cancellation without releasing any callback loan.
    pub fn request_cancel(&mut self) {
        if !self.closing {
            self.closing = true;
            sdk::cancel(&self.loans.connection);
        }
    }
    /// Drain abandoned results after cancellation, then observe final registration disposal.
    /// No abandoned send is reported as delivered by this method.
    pub fn poll_retirement(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionRetirement> {
        if !self.closing {
            return Poll::Pending;
        }
        let _send = self.poll_send(cx);
        let _receive = self.poll_receive(cx);
        let cancellation = self.watches.poll_retirement(cx);
        if self.sending.is_none()
            && self.receiving.is_none()
            && let Poll::Ready(cancelled) = cancellation
        {
            self.loans._provider = None;
            return Poll::Ready(ConnectionRetirement {
                cancelled,
                failed_operations: self
                    .failures
                    .saturating_add(usize::from(self.watches.state.failed())),
            });
        }
        Poll::Pending
    }
}

fn check_start_deadline(start_before: Option<Instant>) -> io::Result<()> {
    if start_before.is_some_and(|deadline| Instant::now() >= deadline) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "native TCP flow opening expired",
        ));
    }
    Ok(())
}

fn qualify_udp_peer(peer: SocketAddr) -> io::Result<SocketAddr> {
    if peer.port() == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // A fixed peer must be a usable source for the replies this connection
    // receives. Multicast requires an independent per-message source owner.
    super::sdk::numeric_scope(peer, super::sdk::EndpointRole::UdpReply)?;
    Ok(peer)
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.request_cancel();
    }
}
fn poll_slot<T>(
    slot: &mut Option<Pending<T>>,
    cx: &mut Context<'_>,
    closing: bool,
    failed: &mut usize,
) -> Poll<Option<io::Result<T>>> {
    let Some(pending) = slot else {
        return Poll::Ready(None);
    };
    match pending.poll(cx) {
        Poll::Ready(result) => {
            if !closing && result.as_ref().is_some_and(Result::is_err) {
                *failed = failed.saturating_add(1);
            }
            *slot = None;
            Poll::Ready(result)
        }
        Poll::Pending => Poll::Pending,
    }
}
