//! Modern Apple DNS flow selectors and retained SDK values.
use block2::Block;
use objc2::{
    extern_class, msg_send,
    rc::{Retained, autoreleasepool},
    runtime::{AnyClass, AnyObject, NSObject},
    sel,
};
use objc2_foundation::{NSArray, NSData, NSError};
use std::{
    borrow::Cow,
    ffi::{CStr, c_char, c_void},
    fmt, io,
    mem::size_of,
    net::SocketAddr,
    num::NonZeroU32,
    ptr::NonNull,
};
mod scope;
pub(super) use scope::numeric_scope;
mod interface;
pub(super) use interface::{Interface, configure_upstream};

/// Native endpoint purpose; a reply source is not interchangeable with a TCP peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointRole {
    Local,
    UdpReply,
    TcpRemote,
}
/// Qualified original scope. The zone remains in the retained SDK endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EndpointScope {
    Unscoped,
    LinkLocal,
    LegacySiteLocal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TcpScope {
    Unscoped,
    LinkLocal(NonZeroU32),
    SiteLocal(SiteHint),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SiteHint {
    None,
    Address(NonZeroU32),
    UrlZone,
}

const ENDPOINT_ADDRESS: u32 = 1;
const ENDPOINT_URL: u32 = 4;

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_endpoint_get_type(endpoint: *const c_void) -> u32;
    fn nw_endpoint_get_address(endpoint: *const c_void) -> *const libc::sockaddr;
    fn nw_endpoint_get_url(endpoint: *const c_void) -> *const c_char;
}

unsafe extern "C" {
    fn gnunet_dns_proxy_copy_url_address(
        url: *const c_char,
        address: *mut *mut AnyObject,
        has_zone: *mut bool,
    ) -> libc::c_int;
    fn gnunet_dns_proxy_copy_application_site_endpoint(
        endpoint: *const c_void,
        destination: *mut *mut AnyObject,
    ) -> libc::c_int;
}

extern_class!(
    #[unsafe(super(NSObject))]
    pub(super) struct NEAppProxyFlow;
);
extern_class!(
    #[unsafe(super(NEAppProxyFlow, NSObject))]
    pub(super) struct NEAppProxyUDPFlow;
);

// SAFETY: NEAppProxyUDPFlow.h and NEAppProxyFlow.h explicitly document instances
// as thread safe. The public Rust owner remains thread-confined; only operation
// guards retain/release this object from SDK callback threads.
unsafe impl Send for NEAppProxyUDPFlow {}
// SAFETY: The same documented native thread-safety covers shared references.
unsafe impl Sync for NEAppProxyUDPFlow {}

pub(super) type NativeFlow = Retained<NEAppProxyUDPFlow>;
pub(super) type ErrorBlock = Block<dyn Fn(*mut NSError)>;
pub(super) type ReadBlock =
    Block<dyn Fn(*mut NSArray<NSData>, *mut NSArray<AnyObject>, *mut NSError)>;

pub(super) use super::error::error_result;

pub(super) unsafe fn adopt(raw: *mut c_void) -> io::Result<NativeFlow> {
    let raw = NonNull::new(raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "null DNS proxy flow"))?;
    let class = AnyClass::get(c"NEAppProxyUDPFlow")
        .ok_or_else(|| unsupported("NetworkExtension UDP flow class unavailable"))?;
    // SAFETY: The adoption caller supplies a live Objective-C object. Validate
    // its native class before treating it as the declared SDK subclass.
    let object = unsafe { raw.cast::<AnyObject>().as_ref() };
    // SAFETY: NSObject's selector receives the native class object.
    let valid: bool = unsafe { msg_send![object, isKindOfClass: class] };
    if !valid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "object is not an NEAppProxyUDPFlow",
        ));
    }
    for selector in [
        sel!(localFlowEndpoint),
        sel!(openWithLocalFlowEndpoint:completionHandler:),
        sel!(readDatagramsAndFlowEndpointsWithCompletionHandler:),
        sel!(writeDatagrams:sentByFlowEndpoints:completionHandler:),
    ] {
        // SAFETY: NSObject supports this query; no unavailable selector is sent.
        let available: bool = unsafe { msg_send![object, respondsToSelector: selector] };
        if !available {
            return Err(unsupported("native UDP flow selectors unavailable"));
        }
    }
    // SAFETY: The live class-checked native object has a +0 borrowed reference;
    // this creates one independent +1 reference for the Rust flow owner.
    unsafe { Retained::retain(raw.cast::<NEAppProxyUDPFlow>().as_ptr()) }.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "native flow retain returned null",
        )
    })
}

pub(super) fn local_endpoint(flow: &NativeFlow) -> io::Result<Option<Endpoint>> {
    // SAFETY: Adoption checked the selector. The SDK returns a nullable +0
    // nw_endpoint_t, which is an Objective-C OS object on Apple platforms.
    let endpoint: Option<Retained<AnyObject>> = unsafe { msg_send![flow, localFlowEndpoint] };
    endpoint.map(Endpoint::from_retained).transpose()
}
pub(super) fn open(flow: &NativeFlow, local: Option<&Endpoint>, callback: &ErrorBlock) {
    let local = local.map(|value| &*value.0);
    // SAFETY: Exact SDK signature, checked selector, retained endpoint and an
    // escaping block whose closure owns every callback loan.
    let _: () =
        unsafe { msg_send![flow, openWithLocalFlowEndpoint: local, completionHandler: callback] };
}
pub(super) fn read(flow: &NativeFlow, callback: &ReadBlock) {
    // SAFETY: Exact SDK signature and checked selector; callback owns its slot.
    let _: () =
        unsafe { msg_send![flow, readDatagramsAndFlowEndpointsWithCompletionHandler: callback] };
}
pub(super) fn write(flow: &NativeFlow, objects: &WriteObjects, callback: &ErrorBlock) {
    // SAFETY: One immutable NSData and its original retained native endpoint;
    // both arrays remain retained through final callback-block disposal.
    let _: () = unsafe {
        msg_send![flow, writeDatagrams: &*objects.data, sentByFlowEndpoints: &*objects.endpoints, completionHandler: callback]
    };
}
pub(super) fn close(flow: &NativeFlow) {
    // SAFETY: Both inherited selectors are present on every adopted SDK flow.
    // They accept nil for a normal local stop and return no close acknowledgement.
    unsafe {
        let _: () = msg_send![flow, closeReadWithError: Option::<&NSError>::None];
        let _: () = msg_send![flow, closeWriteWithError: Option::<&NSError>::None];
    }
}

/// One original Network endpoint. No address constructor is exposed.
#[derive(Clone)]
pub(super) struct Endpoint(Retained<AnyObject>);
// SAFETY: Network/endpoint.h declares nw_endpoint with NW_SENDABLE_OBJECT_DECL,
// which Network/nw_object.h defines as NW_SWIFT_SENDABLE. Only actual endpoints
// received from the SDK enter this wrapper; it exposes no object mutation.
unsafe impl Send for Endpoint {}
// SAFETY: The same native Sendable endpoint contract permits shared retention.
unsafe impl Sync for Endpoint {}
impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeEndpoint")
    }
}
impl Endpoint {
    pub(super) fn object(&self) -> &AnyObject {
        &self.0
    }
    pub(super) fn is_address(&self) -> bool {
        self.kind() == ENDPOINT_ADDRESS
    }
    /// Observe a numeric TCP peer without replacing its original endpoint.
    pub(super) fn tcp_scope(&self) -> io::Result<TcpScope> {
        let (address, url_zone) = match self.kind() {
            ENDPOINT_ADDRESS => (self.socket_addr()?, false),
            ENDPOINT_URL => {
                let Some(qualified) = self.url_address()? else {
                    return Ok(TcpScope::Unscoped);
                };
                qualified
            }
            _ => return Ok(TcpScope::Unscoped),
        };
        let scope = numeric_scope(address, EndpointRole::TcpRemote)?;
        let zone = match address {
            SocketAddr::V6(peer) => NonZeroU32::new(peer.scope_id()),
            SocketAddr::V4(_) => None,
        };
        if url_zone && zone.is_none() && scope != EndpointScope::LegacySiteLocal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TCP URL lacks a usable native zone",
            ));
        }
        Ok(match scope {
            EndpointScope::Unscoped => TcpScope::Unscoped,
            EndpointScope::LinkLocal => {
                TcpScope::LinkLocal(zone.ok_or(io::ErrorKind::InvalidData)?)
            }
            EndpointScope::LegacySiteLocal => TcpScope::SiteLocal(if url_zone {
                SiteHint::UrlZone
            } else {
                zone.map_or(SiteHint::None, SiteHint::Address)
            }),
        })
    }

    pub(super) fn url(&self) -> io::Result<&CStr> {
        // SAFETY: The original URL endpoint lends its terminated URL for this call.
        let url = unsafe { nw_endpoint_get_url(Retained::as_ptr(&self.0).cast()) };
        if url.is_null() {
            return Err(unsupported("native TCP URL endpoint has no URL"));
        }
        // SAFETY: The checked pointer refers to the retained endpoint's C string.
        Ok(unsafe { CStr::from_ptr(url) })
    }

    /// Dial a qualified numeric site-local peer using only the original app
    /// binding for routing. Keep this endpoint as the flow's original peer.
    pub(super) fn application_site_destination(&self) -> io::Result<Cow<'_, Self>> {
        let mut destination = std::ptr::null_mut();
        let status = autoreleasepool(|_| {
            // SAFETY: The original endpoint remains retained for the synchronous
            // call. Success transfers an optional +1 endpoint to this slot.
            unsafe {
                gnunet_dns_proxy_copy_application_site_endpoint(
                    Retained::as_ptr(&self.0).cast(),
                    &raw mut destination,
                )
            }
        });
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        // SAFETY: The SDK returned a new +1 endpoint, or null to reuse the original.
        match unsafe { Retained::from_raw(destination) } {
            Some(destination) => Self::from_retained(destination).map(Cow::Owned),
            None => Ok(Cow::Borrowed(self)),
        }
    }

    fn url_address(&self) -> io::Result<Option<(SocketAddr, bool)>> {
        let url = self.url()?;
        let mut value = std::ptr::null_mut();
        let mut has_zone = false;
        let status = autoreleasepool(|_| {
            // SAFETY: Swift inspects only the borrowed URL and transfers one +1
            // numeric endpoint (or null for a hostname) into this writable slot.
            unsafe {
                gnunet_dns_proxy_copy_url_address(url.as_ptr(), &raw mut value, &raw mut has_zone)
            }
        });
        match status {
            0 => {}
            libc::EINVAL => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TCP URL has an unrepresentable host or interface",
                ));
            }
            code => return Err(io::Error::from_raw_os_error(code)),
        }
        // SAFETY: The successful call transferred its optional +1 endpoint.
        unsafe { Retained::from_raw(value) }
            .map(|value| Self(value).socket_addr().map(|address| (address, has_zone)))
            .transpose()
    }
    pub(super) fn socket_addr(&self) -> io::Result<SocketAddr> {
        // SAFETY: The SDK lends the address for the retained endpoint's lifetime;
        // non-address endpoints return null without a lookup.
        let raw = unsafe { nw_endpoint_get_address(Retained::as_ptr(&self.0).cast()) };
        if raw.is_null() {
            return Err(unsupported("native DNS endpoint has no socket address"));
        }
        // SAFETY: All Darwin socket addresses begin with these two bytes.
        let (len, family) = unsafe { (usize::from((*raw).sa_len), i32::from((*raw).sa_family)) };
        match family {
            libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
                let addr = raw.cast::<libc::sockaddr_in>();
                // SAFETY: The SDK supplies a native sockaddr_in. Read only its
                // initialized fields, not the unused sin_zero bytes.
                let (ip, port) = unsafe { ((*addr).sin_addr.s_addr, (*addr).sin_port) };
                Ok(SocketAddr::from((ip.to_ne_bytes(), u16::from_be(port))))
            }
            libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
                let addr = raw.cast::<libc::sockaddr_in6>();
                // SAFETY: The checked family and length identify a native
                // sockaddr_in6, borrowed while the endpoint remains retained.
                Ok(SocketAddr::V6(unsafe {
                    std::net::SocketAddrV6::new(
                        (*addr).sin6_addr.s6_addr.into(),
                        u16::from_be((*addr).sin6_port),
                        u32::from_be((*addr).sin6_flowinfo),
                        (*addr).sin6_scope_id,
                    )
                }))
            }
            libc::AF_INET | libc::AF_INET6 => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated native flow sockaddr",
            )),
            _ => Err(unsupported("unsupported DNS flow address family")),
        }
    }
    pub(super) fn from_retained(endpoint: Retained<AnyObject>) -> io::Result<Self> {
        let value = Self(endpoint);
        match value.kind() {
            0 => return Err(unsupported("invalid native DNS flow endpoint")),
            ENDPOINT_ADDRESS => {
                value.socket_addr()?;
            }
            _ => {}
        }
        Ok(value)
    }
    fn kind(&self) -> u32 {
        // SAFETY: Only original SDK-provided nw_endpoint_t objects are retained.
        unsafe { nw_endpoint_get_type(Retained::as_ptr(&self.0).cast()) }
    }
    pub(super) fn scope_for(&self, role: EndpointRole) -> io::Result<EndpointScope> {
        // Opaque native endpoints retain their complete SDK identity. Numeric
        // scope qualification must not force a host/service into a sockaddr.
        if self.is_address() {
            return numeric_scope(self.socket_addr()?, role);
        }
        Ok(EndpointScope::Unscoped)
    }
    pub(super) fn qualify_udp_reply(&self, local: Option<&Self>) -> io::Result<()> {
        if !self.is_address() {
            return Ok(());
        }
        let peer = self.socket_addr()?;
        let scope = numeric_scope(peer, EndpointRole::UdpReply)?;
        if scope == EndpointScope::Unscoped {
            return Ok(());
        }
        let local = local
            .ok_or_else(|| unsupported("scoped DNS flow lacks its original local endpoint"))?;
        if local.is_address() {
            scope::check_local_zone(peer, scope, local.socket_addr()?)?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct WriteObjects {
    data: Retained<NSArray<NSData>>,
    endpoints: Retained<NSArray<AnyObject>>,
}
// SAFETY: These private arrays are created here, are immutable, and contain only
// immutable NSData copied from Rust and native Sendable endpoints. No SDK object
// borrowed from an arbitrary caller can enter this wrapper.
unsafe impl Send for WriteObjects {}
// SAFETY: Neither array nor its elements is mutated after construction.
unsafe impl Sync for WriteObjects {}
impl WriteObjects {
    pub(super) fn new(bytes: &[u8], endpoint: &Endpoint) -> Self {
        let data = NSData::with_bytes(bytes);
        Self {
            data: NSArray::from_slice(&[&*data]),
            endpoints: NSArray::from_slice(&[&*endpoint.0]),
        }
    }
}
pub(super) fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
pub(super) mod tests;

pub(super) fn copy_data(data: &NSData, out: &mut Vec<u8>) {
    // SAFETY: Read callbacks borrow SDK-owned, stable data for their
    // invocation. The destination was reserved for exactly this checked length.
    out.extend_from_slice(unsafe { data.as_bytes_unchecked() });
}

pub(super) fn with_arrays<R>(
    data: *mut NSArray<NSData>,
    endpoints: *mut NSArray<AnyObject>,
    use_arrays: impl FnOnce(&NSArray<NSData>, &NSArray<AnyObject>) -> io::Result<R>,
) -> io::Result<R> {
    // SAFETY: Only SDK read callbacks call this helper and bound these references
    // to their invocation. Neither borrowed reference is returned publicly.
    match unsafe { (data.as_ref(), endpoints.as_ref()) } {
        (Some(data), Some(endpoints)) => use_arrays(data, endpoints),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing native DNS read arrays",
        )),
    }
}
