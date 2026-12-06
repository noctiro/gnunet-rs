//! Original TCP application flow, bounded operations and independent half-closes.
use super::{
    callback::{Callback, thread_safe},
    input::FlowId,
    lifetime::{self, Pending},
    provider::ProviderLease,
    sdk::{Endpoint, configure_upstream},
};
use block2::RcBlock;
use objc2_foundation::NSError;
use std::{
    borrow::Cow,
    ffi::c_void,
    fmt, io,
    marker::PhantomData,
    net::SocketAddr,
    rc::Rc,
    task::{Context, Poll},
};
#[expect(
    unsafe_code,
    reason = "Application TCP read consumes invocation-borrowed NSData from the checked SDK callback"
)]
mod read;
mod route;
#[expect(
    unsafe_code,
    reason = "Checked original TCP Objective-C flow and invocation-borrowed native read data"
)]
mod sdk;
pub use read::TcpRead;
pub use route::{SiteLocalTcpAuthority, SiteLocalTcpRoute, TcpInterfaceObservedAt};

use crate::{SiteLocalInterface, limits::MAX_TCP_CHUNK_BYTES};
pub(super) use sdk::InterfaceSnapshot;
use sdk::UpstreamInterface;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Unopened,
    Opening,
    Open,
    StartingUpstream,
    Relaying,
    Closing,
}
/// Final callback-loan bookkeeping after both local close requests.
#[derive(Clone, Copy, Debug)]
pub struct TcpRetirement {
    failed_operations: usize,
}
impl TcpRetirement {
    /// Whether an operation or callback failed; no SDK close ACK is implied.
    pub const fn has_failure(&self) -> bool {
        self.failed_operations != 0
    }
    /// Number of failed original operations observed by polling.
    pub const fn failed_operations(&self) -> usize {
        self.failed_operations
    }
}
/// One exclusively adopted original TCP flow; all native callbacks retain their
/// own owners. It stays on its adopting thread and spawns no task or provider.
pub struct TcpFlow {
    id: FlowId,
    native: sdk::Native,
    remote: Endpoint,
    route: sdk::FlowRoute,
    phase: Phase,
    open: Option<Pending<InterfaceSnapshot>>,
    read: Option<Pending<TcpRead>>,
    write: Option<Pending<()>>,
    read_closed: bool,
    write_closed: bool,
    read_ended: bool,
    failed_operations: usize,
    _thread: PhantomData<Rc<()>>,
    provider: Option<ProviderLease>,
}
impl fmt::Debug for TcpFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpFlow")
            .field("id", &self.id)
            .field("phase", &self.phase)
            .field("reading", &self.read.is_some())
            .field("writing", &self.write.is_some())
            .finish_non_exhaustive()
    }
}

/// A resolved route and its rollback guard, lent only during upstream startup.
pub(super) struct UpstreamRoute<'flow> {
    flow: &'flow sdk::Native,
    endpoint: &'flow Endpoint,
    interface: Option<UpstreamInterface<'flow>>,
    provider: Option<&'flow ProviderLease>,
}

pub(super) enum UpstreamStart<T> {
    Started(T),
    BindingAppeared(InterfaceSnapshot),
}

impl<'flow> UpstreamRoute<'flow> {
    pub(super) fn reserve_connection(&self) -> io::Result<Option<ProviderLease>> {
        self.provider.map(ProviderLease::reserve_child).transpose()
    }

    pub(super) const fn endpoint(&self) -> &'flow Endpoint {
        self.endpoint
    }

    pub(super) fn destination(&self) -> io::Result<Cow<'flow, Endpoint>> {
        if self
            .interface
            .as_ref()
            .is_some_and(UpstreamInterface::is_application_site)
        {
            self.endpoint.application_site_destination()
        } else {
            Ok(Cow::Borrowed(self.endpoint))
        }
    }

    /// The private constructor lends its original unsubmitted nw_parameters_t.
    #[expect(
        unsafe_code,
        reason = "The Network constructor lends live parameters for original flow metadata and interface"
    )]
    pub(super) unsafe fn configure(&self, parameters: *mut c_void) {
        // SAFETY: The private caller retains the original unsubmitted parameters.
        unsafe {
            configure_upstream(
                self.flow,
                self.interface.as_ref().map(UpstreamInterface::interface),
                parameters,
            )
        };
    }

    pub(super) fn check_before_start(&self) -> io::Result<Option<InterfaceSnapshot>> {
        match &self.interface {
            Some(interface) => interface.check_before_start(),
            None => sdk::check_system_before_start(self.flow),
        }
    }

    pub(super) fn commit(self) -> Option<SiteLocalTcpRoute> {
        self.interface.and_then(UpstreamInterface::commit)
    }
}

impl TcpFlow {
    /// Retain one unopened TCP flow from the native provider.
    ///
    /// # Safety
    /// `flow` must be a live borrowed NEAppProxyTCPFlow exclusively adopted once.
    /// The provider lifetime covers every operation and retained callback loan.
    /// No other owner may open, read, write or close this same SDK flow.
    ///
    /// # Errors
    /// Refuses unsupported selectors/endpoints, invalid zones or exhausted identity.
    #[expect(
        unsafe_code,
        reason = "Provider supplies the original live SDK object; subsequent operations retain checked typed owners"
    )]
    pub unsafe fn adopt(flow: *mut c_void) -> io::Result<Self> {
        // SAFETY: The caller supplies the exclusive SDK object and native lifetime.
        unsafe { Self::adopt_observed(flow, None) }
    }

    /// Adopt the original loan with its route observation from admission.
    ///
    /// # Safety
    /// The caller must satisfy [`Self::adopt`] and supply only a snapshot of this flow.
    #[expect(
        unsafe_code,
        reason = "The raw entry point and accepted loan supply the live exclusive SDK object"
    )]
    pub(super) unsafe fn adopt_observed(
        flow: *mut c_void,
        admitted: Option<InterfaceSnapshot>,
    ) -> io::Result<Self> {
        // SAFETY: Both callers supply an exclusive live SDK flow.
        let native = unsafe { sdk::adopt(flow)? };
        let remote = sdk::remote(&native)?;
        let route = sdk::route(&native, &remote, admitted)?;
        Ok(Self {
            id: FlowId::next()?,
            provider: None,
            native,
            remote,
            route,
            phase: Phase::Unopened,
            open: None,
            read: None,
            write: None,
            read_closed: false,
            write_closed: false,
            read_ended: false,
            failed_operations: 0,
            _thread: PhantomData,
        })
    }
    pub(super) fn attach_provider(&mut self, lease: ProviderLease) {
        self.provider = Some(lease);
    }
    pub(super) fn start_upstream<T>(
        &mut self,
        site_interface: Option<&SiteLocalInterface>,
        mut start: impl FnMut(UpstreamRoute<'_>) -> io::Result<UpstreamStart<T>>,
    ) -> io::Result<Option<T>> {
        self.require_open()?;
        if self.phase == Phase::Relaying {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "TCP flow already reserved its upstream connection",
            ));
        }
        // Preparation can temporarily change the SDK flow's interface.
        // Close on failure: a new attempt could mistake our own write for
        // an application binding that arrived while preparation unwound.
        self.phase = Phase::StartingUpstream;
        let result = (|| loop {
            let interface =
                match self
                    .route
                    .upstream_interface(&self.native, &self.remote, site_interface)?
                {
                    sdk::UpstreamSelection::Ready(interface) => interface,
                    // No upstream was created and the flow interface was not written.
                    sdk::UpstreamSelection::AwaitingApplicationInterface => break Ok(None),
                };
            match start(UpstreamRoute {
                flow: &self.native,
                endpoint: &self.remote,
                interface,
                provider: self.provider.as_ref(),
            })? {
                UpstreamStart::Started(connection) => break Ok(Some(connection)),
                UpstreamStart::BindingAppeared(snapshot) => {
                    // Only an unbound candidate can see a new application binding.
                    // Its unstarted connection has already been discarded.
                    self.route
                        .observe(snapshot, TcpInterfaceObservedAt::AfterOpen);
                }
            }
        })();
        match &result {
            Ok(Some(_)) => self.phase = Phase::Relaying,
            Ok(None) => self.phase = Phase::Open,
            Err(error) => self.abort(error),
        }
        result
    }
    /// Non-reused original flow identity.
    pub const fn id(&self) -> FlowId {
        self.id
    }
    /// Original remote endpoint observations, including the native IPv6 zone.
    /// # Errors
    /// Refuses a native endpoint whose address cannot be represented losslessly.
    pub fn remote_addr(&self) -> io::Result<SocketAddr> {
        self.remote.socket_addr()
    }
    /// Whether the original endpoint describes a numeric IPv6 site-local peer.
    pub const fn is_site_local(&self) -> bool {
        self.route.is_site_local()
    }

    /// Whether the upstream must be qualified against a Network.framework interface.
    /// A connected socket's peer address alone cannot establish this binding.
    pub fn requires_original_interface(&self) -> bool {
        self.route.requires_interface(&self.native)
    }
    /// Open the flow while preserving any local endpoint the application bound.
    /// # Errors
    /// Refuses duplicate opening or admission after local close.
    pub fn begin_open(&mut self) -> io::Result<()> {
        if self.phase != Phase::Unopened {
            return Err(state_error("TCP flow cannot be opened in this state"));
        }
        let (pending, publisher, disposed) = lifetime::reserve();
        let callback = Callback::new(
            publisher,
            self.native.clone(),
            disposed,
            self.provider.clone(),
        );
        let block = RcBlock::new(thread_safe(move |error| {
            callback.invoke(|native| {
                super::sdk::error_result(error)?;
                // The SDK may expose the binding here before the escaping
                // block and the caller's pending operation retire.
                Ok(InterfaceSnapshot::read(native))
            });
        }));
        self.route
            .observe_interface(&self.native, TcpInterfaceObservedAt::BeforeOpen);
        self.open = Some(pending);
        self.phase = Phase::Opening;
        sdk::open(&self.native, &block);
        Ok(())
    }
    /// Observe opening after result and callback-argument disposal.
    pub fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<()>>> {
        match poll_slot(&mut self.open, cx, &mut self.failed_operations) {
            Poll::Ready(Some(Ok(snapshot))) => {
                if self.phase == Phase::Opening {
                    self.route
                        .observe(snapshot, TcpInterfaceObservedAt::AfterOpen);
                    self.phase = Phase::Open;
                }
                Poll::Ready(Some(Ok(())))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
    /// Submit one native read with a bound on the delivery copied from the SDK.
    /// # Errors
    /// Refuses ended/closed/unopened reads, an existing read or invalid allocation bounds.
    pub fn begin_read(&mut self, maximum: usize) -> io::Result<()> {
        self.require_open()?;
        if self.read_closed || self.read_ended {
            return Err(state_error("TCP read direction ended"));
        }
        if self.read.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let limit = read::Limit::new(maximum)?;
        let (pending, publisher, disposed) = lifetime::reserve();
        let callback = Callback::new(
            publisher,
            (self.native.clone(), limit),
            disposed,
            self.provider.clone(),
        );
        let block = RcBlock::new(thread_safe(move |data, error| {
            callback.invoke(|(_, limit)| limit.complete(data, error))
        }));
        self.read = Some(pending);
        sdk::read(&self.native, &block);
        Ok(())
    }
    /// Observe one original chunk/EOF only after callback arguments retire.
    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<TcpRead>>> {
        let result = poll_slot(&mut self.read, cx, &mut self.failed_operations);
        if matches!(&result, Poll::Ready(Some(Ok(TcpRead::End)))) {
            self.read_ended = true;
        }
        result
    }
    /// Submit one copied immutable chunk without taking the caller's buffer.
    /// Callback retention survives owner/wait cancellation; the same bytes are
    /// never replayed by this owner.
    /// # Errors
    /// Refuses closed/unopened writes, an outstanding write or oversized data.
    pub fn begin_write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.require_open()?;
        if self.write_closed {
            return Err(state_error("TCP write direction closed"));
        }
        if self.write.is_some() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if bytes.len() > MAX_TCP_CHUNK_BYTES {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let data = sdk::WriteData::new(bytes);
        let (pending, publisher, disposed) = lifetime::reserve();
        let callback = Callback::new(
            publisher,
            (self.native.clone(), data.clone()),
            disposed,
            self.provider.clone(),
        );
        let block = RcBlock::new(thread_safe(move |error| {
            callback.invoke(|_| super::sdk::error_result(error))
        }));
        self.write = Some(pending);
        sdk::write(&self.native, &data, &block);
        Ok(())
    }
    /// Observe a complete local application-buffer write, not application consumption.
    pub fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<()>>> {
        poll_slot(&mut self.write, cx, &mut self.failed_operations)
    }
    /// Half-close application reads once, preserving the write direction.
    pub fn close_read(&mut self) {
        self.finish_read(None);
    }
    fn finish_read(&mut self, error: Option<&NSError>) {
        if !self.read_closed {
            self.read_closed = true;
            sdk::close_read(&self.native, error);
        }
        self.update_closing();
    }
    /// Half-close application writes once, preserving the read direction.
    pub fn close_write(&mut self) {
        self.finish_write(None);
    }
    fn finish_write(&mut self, error: Option<&NSError>) {
        if !self.write_closed {
            self.write_closed = true;
            sdk::close_write(&self.native, error);
        }
        self.update_closing();
    }
    /// Close both directions without discarding callback retirement debt.
    pub fn request_close(&mut self) {
        self.close_read();
        self.close_write();
    }
    /// Fail the still-open directions with an Apple flow error. Outstanding
    /// native operations retain their callback loans until retirement.
    pub fn abort(&mut self, cause: &io::Error) {
        if self.phase != Phase::Closing {
            let error = super::error::flow_failure(cause);
            self.finish_read(Some(&error));
            self.finish_write(Some(&error));
        }
    }
    /// Observe both close requests and all original operation loans retired.
    pub fn poll_retirement(&mut self, _cx: &mut Context<'_>) -> Poll<TcpRetirement> {
        if self.phase == Phase::Closing
            && self.open.is_none()
            && self.read.is_none()
            && self.write.is_none()
        {
            Poll::Ready(TcpRetirement {
                failed_operations: self.failed_operations,
            })
        } else {
            Poll::Pending
        }
    }
    fn update_closing(&mut self) {
        if self.read_closed && self.write_closed {
            self.phase = Phase::Closing;
        }
    }
    fn require_open(&self) -> io::Result<()> {
        if matches!(self.phase, Phase::Open | Phase::Relaying) {
            Ok(())
        } else {
            Err(state_error("TCP flow is not open"))
        }
    }
}
impl Drop for TcpFlow {
    fn drop(&mut self) {
        self.request_close();
    }
}
fn state_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, message)
}
fn poll_slot<T>(
    slot: &mut Option<Pending<T>>,
    cx: &mut Context<'_>,
    failed: &mut usize,
) -> Poll<Option<io::Result<T>>> {
    let Some(pending) = slot else {
        return Poll::Ready(None);
    };
    match pending.poll(cx) {
        Poll::Ready(result) => {
            if result.as_ref().is_some_and(Result::is_err) {
                *failed = failed.saturating_add(1);
            }
            *slot = None;
            Poll::Ready(result)
        }
        Poll::Pending => Poll::Pending,
    }
}
