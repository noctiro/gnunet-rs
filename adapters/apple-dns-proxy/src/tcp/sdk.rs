//! Typed TCP flow SDK selectors; only original retained endpoint objects open it.
use super::super::sdk::{Endpoint, ErrorBlock, Interface, NEAppProxyFlow, SiteHint, TcpScope};
use super::{SiteLocalTcpAuthority, SiteLocalTcpRoute, TcpInterfaceObservedAt};
use crate::SiteLocalInterface;
use block2::Block;
mod binding;
use binding::{Binding, BindingChanged, InterfaceSample, Observation};
use objc2::{
    extern_class, msg_send,
    rc::{Retained, autoreleasepool},
    runtime::{AnyClass, AnyObject, NSObject},
    sel,
};
use objc2_foundation::{NSData, NSError};
use std::{
    ffi::{c_char, c_void},
    io,
    num::NonZeroU32,
    ptr::NonNull,
};

unsafe extern "C" {
    fn gnunet_dns_proxy_copy_site_interface(
        flow: *const c_void,
        hint: u32,
        zone_url: *const c_char,
        site_interface: *const c_char,
        original: *const c_void,
        interface: *mut *mut AnyObject,
        installed: *mut *mut AnyObject,
        source: *mut u8,
    ) -> libc::c_int;
}

extern_class!(
    #[unsafe(super(NEAppProxyFlow, NSObject))]
    pub(super) struct NEAppProxyTCPFlow;
);
// SAFETY: NEAppProxyFlow documents native instances as thread safe. The public
// owner stays thread-confined; only callback guards retain/release references.
unsafe impl Send for NEAppProxyTCPFlow {}
// SAFETY: The same native thread-safety covers shared retained references.
unsafe impl Sync for NEAppProxyTCPFlow {}
pub(super) type Native = Retained<NEAppProxyTCPFlow>;
pub(super) type ReadBlock = Block<dyn Fn(*mut NSData, *mut NSError)>;

/// Native binding as reported at one SDK callback or owner observation.
pub(crate) struct InterfaceSnapshot(InterfaceSample<Interface>);

impl InterfaceSnapshot {
    /// Capture the route before the native admission callback returns.
    ///
    /// # Safety
    /// The object is a live NEAppProxyTCPFlow passed to a checked provider.
    pub(crate) unsafe fn at_admission(flow: &AnyObject) -> Self {
        // SAFETY: The provider identified the SDK class and checked its selectors.
        Self::read(unsafe { &*std::ptr::from_ref(flow).cast::<NEAppProxyTCPFlow>() })
    }

    pub(super) fn read(flow: &NEAppProxyTCPFlow) -> Self {
        Self::read_when(flow, true)
    }

    fn read_when(flow: &NEAppProxyTCPFlow, include_unbound_interface: bool) -> Self {
        Self(InterfaceSample::read(
            include_unbound_interface,
            || is_bound(flow),
            || Interface::of(flow),
        ))
    }

    fn application_at_selection(flow: &NEAppProxyTCPFlow, captured: Option<Interface>) -> Self {
        let interface = captured.or_else(|| match Self::read(flow).0 {
            InterfaceSample::Application(interface) => interface,
            InterfaceSample::Unbound(_) => None,
        });
        Self(InterfaceSample::Application(interface))
    }
}

pub(super) unsafe fn adopt(raw: *mut c_void) -> io::Result<Native> {
    let raw = NonNull::new(raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "null TCP proxy flow"))?;
    let class = AnyClass::get(c"NEAppProxyTCPFlow")
        .ok_or_else(|| unsupported("NetworkExtension TCP flow class unavailable"))?;
    // SAFETY: The adoption caller supplies a live Objective-C object.
    let object = unsafe { raw.cast::<AnyObject>().as_ref() };
    // SAFETY: NSObject accepts this class test before typed adoption.
    let valid: bool = unsafe { msg_send![object, isKindOfClass: class] };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "object is not NEAppProxyTCPFlow",
        ));
    }
    for selector in [
        sel!(remoteFlowEndpoint),
        sel!(openWithLocalFlowEndpoint:completionHandler:),
        sel!(readDataWithCompletionHandler:),
        sel!(writeData:withCompletionHandler:),
        #[cfg(target_os = "macos")]
        sel!(setMetadata:),
        sel!(isBound),
        sel!(networkInterface),
        sel!(setNetworkInterface:),
    ] {
        // SAFETY: NSObject selector availability check requires no flow operation.
        let present: bool = unsafe { msg_send![object, respondsToSelector: selector] };
        if !present {
            return Err(unsupported("native TCP flow selectors unavailable"));
        }
    }
    // SAFETY: A live checked +0 SDK object becomes one independent +1 reference.
    unsafe { Retained::retain(raw.cast::<NEAppProxyTCPFlow>().as_ptr()) }
        .ok_or_else(|| io::Error::other("TCP flow retain returned null"))
}
pub(super) fn remote(flow: &Native) -> io::Result<Endpoint> {
    // SAFETY: The checked selector returns the original flow's remote endpoint.
    let endpoint: Option<Retained<AnyObject>> = unsafe { msg_send![flow, remoteFlowEndpoint] };
    Endpoint::from_retained(endpoint.ok_or_else(|| unsupported("TCP flow has no remote endpoint"))?)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Route {
    System,
    Application(Option<NonZeroU32>),
    UnboundLinkLocal(NonZeroU32),
    ApplicationSite,
    UnboundSite(SiteHint),
}

#[derive(Debug, Eq, PartialEq)]
enum Selected<I> {
    System,
    Application(I),
    UnboundLinkLocal(I),
    Site(SiteHint, Option<I>),
    AwaitingApplicationInterface,
}

enum SiteSelection<'flow> {
    Unbound(UpstreamInterface<'flow>),
    Application(InterfaceSnapshot),
}

impl Route {
    const fn for_scope(scope: TcpScope, app_bound: bool) -> Self {
        match scope {
            // Darwin consults sin6_scope_id for route selection only when
            // there is no binding. Keep the bound interface and the site
            // endpoint as supplied, even when their numeric IDs differ.
            TcpScope::SiteLocal(_) if app_bound => Self::ApplicationSite,
            TcpScope::SiteLocal(hint) => Self::UnboundSite(hint),
            TcpScope::LinkLocal(index) if app_bound => Self::Application(Some(index)),
            TcpScope::LinkLocal(index) => Self::UnboundLinkLocal(index),
            TcpScope::Unscoped if app_bound => Self::Application(None),
            TcpScope::Unscoped => Self::System,
        }
    }

    const fn requires_interface(self) -> bool {
        !matches!(self, Self::System)
    }

    fn select<I>(
        self,
        original: Option<I>,
        index_of: impl FnOnce(&I) -> u32,
    ) -> io::Result<Selected<I>> {
        let expected = match self {
            Self::System => return Ok(Selected::System),
            Self::UnboundSite(hint) => return Ok(Selected::Site(hint, original)),
            Self::UnboundLinkLocal(index) => {
                return require_original(original, Some(index), index_of)
                    .map(Selected::UnboundLinkLocal);
            }
            Self::ApplicationSite => None,
            Self::Application(scope) => scope,
        };
        if original.is_none() {
            return Ok(Selected::AwaitingApplicationInterface);
        }
        require_original(original, expected, index_of).map(Selected::Application)
    }
}

fn require_original<I>(
    original: Option<I>,
    expected: Option<NonZeroU32>,
    index: impl FnOnce(&I) -> u32,
) -> io::Result<I> {
    let interface =
        original.ok_or_else(|| unsupported("TCP flow requires its original network interface"))?;
    let index = index(&interface);
    if index == 0 || expected.is_some_and(|expected| index != expected.get()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TCP destination scope does not match the original flow interface",
        ));
    }
    Ok(interface)
}

fn unbound_site_interface<'flow>(
    flow: &'flow Native,
    remote: &Endpoint,
    hint: SiteHint,
    fallback: Option<&SiteLocalInterface>,
    original: Option<&Observation<Interface>>,
) -> io::Result<SiteSelection<'flow>> {
    let (index, zone_url) = match hint {
        SiteHint::None => (0, std::ptr::null()),
        SiteHint::Address(index) => (index.get(), std::ptr::null()),
        SiteHint::UrlZone => (0, remote.url()?.as_ptr()),
    };
    let mut interface = std::ptr::null_mut();
    let mut installed = std::ptr::null_mut();
    let mut source = 0;
    let status = autoreleasepool(|_| {
        // SAFETY: This is the exclusively adopted, retained NEAppProxyTCPFlow.
        // The original URL, interface and configured name outlive this synchronous
        // call, which transfers a retained interface on success or EALREADY and
        // the retained post-write flow interface when an installation succeeds.
        unsafe {
            gnunet_dns_proxy_copy_site_interface(
                Retained::as_ptr(flow).cast(),
                index,
                zone_url,
                fallback.map_or(std::ptr::null(), SiteLocalInterface::as_ptr),
                original.map_or(std::ptr::null(), |observation| {
                    observation.interface.raw().cast_const()
                }),
                &raw mut interface,
                &raw mut installed,
                &raw mut source,
            )
        }
    });
    match status {
        0 => {
            // SAFETY: This is the overlay's optional +1 post-write snapshot.
            let installation = unsafe { Interface::from_owned(installed) };
            // SAFETY: The overlay returned its +1 nw_interface_t for this flow.
            let interface = unsafe { Interface::from_owned(interface) }
                .ok_or_else(|| io::Error::other("missing selected site-local TCP interface"))?;
            let mut selected = UpstreamInterface {
                interface,
                flow,
                authority: InterfaceAuthority::Unbound(installation),
                site_route: None,
            };
            // Source codes are declared by the Apple Swift overlay. It may
            // observe an interface first reported after Rust read the flow.
            let authority = match source {
                1 => SiteLocalTcpAuthority::FlowInterface(
                    original.map_or(TcpInterfaceObservedAt::AfterOpen, |observation| {
                        observation.at
                    }),
                ),
                2 => SiteLocalTcpAuthority::EndpointInterface,
                3 => SiteLocalTcpAuthority::AddressScope,
                4 => SiteLocalTcpAuthority::UrlZone,
                5 => SiteLocalTcpAuthority::ConfiguredDefault,
                _ => return Err(io::Error::other("unknown site-local TCP route source")),
            };
            selected.record_site_route(authority)?;
            Ok(SiteSelection::Unbound(selected))
        }
        libc::EALREADY => Ok(SiteSelection::Application(
            InterfaceSnapshot::application_at_selection(
                flow,
                // SAFETY: The overlay saw the application binding before changing
                // the flow interface. It transfers the SDK's +1 snapshot or null.
                unsafe { Interface::from_owned(interface) },
            ),
        )),
        libc::ENOTSUP => Err(unsupported("site-local TCP destination has no interface")),
        libc::ENODEV => Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "selected site-local TCP interface is unavailable",
        )),
        libc::EINVAL => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting site-local TCP interface",
        )),
        code => Err(io::Error::from_raw_os_error(code)),
    }
}

pub(super) struct FlowRoute {
    scope: TcpScope,
    binding: Binding<Interface>,
}

pub(super) enum UpstreamSelection<'flow> {
    Ready(Option<UpstreamInterface<'flow>>),
    AwaitingApplicationInterface,
}

/// An interface provisionally installed on the original flow is rolled back
/// unless the upstream connection starts.
pub(crate) struct UpstreamInterface<'flow> {
    interface: Interface,
    flow: &'flow Native,
    authority: InterfaceAuthority,
    site_route: Option<SiteLocalTcpRoute>,
}

enum InterfaceAuthority {
    Application,
    Unbound(Option<Interface>),
}

impl UpstreamInterface<'_> {
    pub(super) fn is_application_site(&self) -> bool {
        self.site_route.is_some() && matches!(self.authority, InterfaceAuthority::Application)
    }

    pub(crate) const fn interface(&self) -> &Interface {
        &self.interface
    }

    fn record_site_route(&mut self, authority: SiteLocalTcpAuthority) -> io::Result<()> {
        let interface_index = NonZeroU32::new(self.interface.index())
            .ok_or_else(|| io::Error::other("selected site-local TCP interface has no index"))?;
        self.site_route = Some(SiteLocalTcpRoute {
            authority,
            interface_index,
        });
        Ok(())
    }

    /// Confirm the route still honors the original flow at native submission.
    pub(crate) fn check_before_start(&self) -> io::Result<Option<InterfaceSnapshot>> {
        let authority = match &self.authority {
            InterfaceAuthority::Application => SubmissionAuthority::Application,
            InterfaceAuthority::Unbound(Some(_)) => SubmissionAuthority::Installed,
            InterfaceAuthority::Unbound(None) => SubmissionAuthority::Observed,
        };
        let sample = InterfaceSnapshot::read(self.flow);
        if let Some(binding) = reselect(authority, sample, |other| {
            self.interface.same_interface(other)
        })? {
            return Ok(Some(binding));
        }
        if !self.interface.is_current() {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "selected TCP flow interface is unavailable",
            ));
        }
        Ok(None)
    }

    pub(crate) fn commit(mut self) -> Option<SiteLocalTcpRoute> {
        if let InterfaceAuthority::Unbound(installation) = &mut self.authority {
            *installation = None;
        }
        self.site_route
    }
}

#[derive(Clone, Copy)]
enum SubmissionAuthority {
    System,
    Application,
    Observed,
    Installed,
}

#[derive(Debug, Eq, PartialEq)]
enum Submission<I> {
    Keep,
    Reselect(Option<I>),
}

fn check_submission<I>(
    authority: SubmissionAuthority,
    observed: InterfaceSample<I>,
    same: impl Fn(&I) -> bool,
) -> Result<Submission<I>, BindingChanged> {
    use InterfaceSample::{Application, Unbound};
    use SubmissionAuthority as Authority;

    match (authority, observed) {
        // A retained app binding remains authoritative when the SDK stops
        // reporting it. A later positive report may contradict it.
        (Authority::Application, Application(Some(actual))) if !same(&actual) => {
            Err(BindingChanged)
        }
        (Authority::Application, _) => Ok(Submission::Keep),
        // A flow the provider has not written can still supply a late binding.
        (Authority::System | Authority::Observed, Application(binding)) => {
            Ok(Submission::Reselect(binding))
        }
        (Authority::System, Unbound(_)) | (Authority::Observed, Unbound(None)) => {
            Ok(Submission::Keep)
        }
        (Authority::Observed | Authority::Installed, Unbound(Some(actual))) if same(&actual) => {
            Ok(Submission::Keep)
        }
        _ => Err(BindingChanged),
    }
}

fn reselect(
    authority: SubmissionAuthority,
    snapshot: InterfaceSnapshot,
    same: impl Fn(&Interface) -> bool,
) -> io::Result<Option<InterfaceSnapshot>> {
    Ok(match check_submission(authority, snapshot.0, same)? {
        Submission::Keep => None,
        Submission::Reselect(binding) => {
            Some(InterfaceSnapshot(InterfaceSample::Application(binding)))
        }
    })
}

pub(super) fn check_system_before_start(flow: &Native) -> io::Result<Option<InterfaceSnapshot>> {
    reselect(
        SubmissionAuthority::System,
        InterfaceSnapshot::read_when(flow, false),
        |_| false,
    )
}

impl Drop for UpstreamInterface<'_> {
    fn drop(&mut self) {
        if let InterfaceAuthority::Unbound(Some(installation)) = &self.authority
            && !is_bound(self.flow)
            && Interface::of(self.flow).is_some_and(|current| current.raw() == installation.raw())
            && !is_bound(self.flow)
        {
            // SAFETY: This exclusively adopted flow's checked setter accepts
            // nil. The unbound flow still exposes this attempt's exact object.
            let _: () =
                unsafe { msg_send![self.flow, setNetworkInterface: Option::<&AnyObject>::None] };
        }
    }
}

pub(super) fn route(
    flow: &Native,
    remote: &Endpoint,
    admitted: Option<InterfaceSnapshot>,
) -> io::Result<FlowRoute> {
    let mut route = FlowRoute {
        scope: remote.tcp_scope()?,
        binding: Binding::Unbound(Ok(None)),
    };
    if let Some(snapshot) = admitted {
        route.observe(snapshot, TcpInterfaceObservedAt::BeforeOpen);
    } else {
        route.observe_interface(flow, TcpInterfaceObservedAt::BeforeOpen);
    }
    Ok(route)
}

fn is_bound(flow: &NEAppProxyTCPFlow) -> bool {
    // SAFETY: Flow adoption checked this read-only application binding selector.
    unsafe { msg_send![flow, isBound] }
}

impl FlowRoute {
    pub(super) const fn is_site_local(&self) -> bool {
        matches!(self.scope, TcpScope::SiteLocal(_))
    }

    pub(super) fn observe(&mut self, snapshot: InterfaceSnapshot, at: TcpInterfaceObservedAt) {
        let sample = snapshot.0;
        if Route::for_scope(
            self.scope,
            self.binding.application_bound() || sample.is_application(),
        )
        .requires_interface()
        {
            self.binding.observe(sample, at, Interface::same_interface);
        }
    }

    pub(super) fn observe_interface(&mut self, flow: &Native, at: TcpInterfaceObservedAt) {
        let include_unbound = Route::for_scope(self.scope, false).requires_interface();
        self.observe(InterfaceSnapshot::read_when(flow, include_unbound), at);
    }

    pub(super) fn requires_interface(&self, flow: &Native) -> bool {
        Route::for_scope(self.scope, self.binding.application_bound()).requires_interface()
            || is_bound(flow)
    }

    pub(super) fn upstream_interface<'flow>(
        &mut self,
        flow: &'flow Native,
        remote: &Endpoint,
        fallback: Option<&SiteLocalInterface>,
    ) -> io::Result<UpstreamSelection<'flow>> {
        self.observe_interface(flow, TcpInterfaceObservedAt::AfterOpen);
        self.select_upstream(flow, remote, fallback)
    }

    fn select_upstream<'flow>(
        &mut self,
        flow: &'flow Native,
        remote: &Endpoint,
        fallback: Option<&SiteLocalInterface>,
    ) -> io::Result<UpstreamSelection<'flow>> {
        let index = |entry: &&Observation<Interface>| entry.interface.index();
        let (selected, authority) = loop {
            let route = Route::for_scope(self.scope, self.binding.application_bound());
            match route.select(self.binding.original()?, index)? {
                Selected::System => return Ok(UpstreamSelection::Ready(None)),
                Selected::AwaitingApplicationInterface => {
                    return Ok(UpstreamSelection::AwaitingApplicationInterface);
                }
                Selected::Application(original) => {
                    break (original, InterfaceAuthority::Application);
                }
                Selected::UnboundLinkLocal(original) => {
                    break (original, InterfaceAuthority::Unbound(None));
                }
                Selected::Site(hint, original) => {
                    match unbound_site_interface(flow, remote, hint, fallback, original)? {
                        SiteSelection::Unbound(selected) => {
                            return Ok(UpstreamSelection::Ready(Some(selected)));
                        }
                        SiteSelection::Application(snapshot) => {
                            // The overlay detected the binding before any interface
                            // write. Its authority persists if the interface is late.
                            self.observe(snapshot, TcpInterfaceObservedAt::AfterOpen);
                        }
                    }
                }
            }
        };
        let mut upstream = UpstreamInterface {
            interface: selected.interface.clone(),
            flow,
            authority,
            site_route: None,
        };
        if self.is_site_local() {
            upstream.record_site_route(SiteLocalTcpAuthority::ApplicationBinding(selected.at))?;
        }
        Ok(UpstreamSelection::Ready(Some(upstream)))
    }
}

#[cfg(test)]
mod tests;

pub(super) fn open(flow: &Native, callback: &ErrorBlock) {
    // SAFETY: The public SDK accepts nil and preserves an app-bound local
    // endpoint. The escaping block owns the original open callback context.
    let _: () = unsafe {
        msg_send![flow, openWithLocalFlowEndpoint: Option::<&AnyObject>::None, completionHandler: callback]
    };
}
pub(super) fn read(flow: &Native, callback: &ReadBlock) {
    // SAFETY: The original operation callback owns its preallocated result slot.
    let _: () = unsafe { msg_send![flow, readDataWithCompletionHandler: callback] };
}
pub(super) fn write(flow: &Native, data: &WriteData, callback: &ErrorBlock) {
    // SAFETY: Immutable copied data remains retained in the callback until disposal.
    let _: () = unsafe { msg_send![flow, writeData: &*data.0, withCompletionHandler: callback] };
}
pub(super) fn close_read(flow: &Native, error: Option<&NSError>) {
    // SAFETY: Inherited selector accepts a flow error or nil for normal half-close.
    let _: () = unsafe { msg_send![flow, closeReadWithError: error] };
}
pub(super) fn close_write(flow: &Native, error: Option<&NSError>) {
    // SAFETY: Inherited selector accepts a flow error or nil for normal half-close.
    let _: () = unsafe { msg_send![flow, closeWriteWithError: error] };
}
fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

/// Private immutable copied data, retained until final callback disposal.
#[derive(Clone)]
pub(super) struct WriteData(Retained<NSData>);
// SAFETY: Only immutable NSData copied from Rust bytes enters this wrapper.
unsafe impl Send for WriteData {}
// SAFETY: Neither this native immutable NSData nor its storage is mutated.
unsafe impl Sync for WriteData {}
impl WriteData {
    pub(super) fn new(bytes: &[u8]) -> Self {
        Self(NSData::with_bytes(bytes))
    }
}
