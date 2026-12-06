use std::num::NonZeroU32;

/// Stage at which the provider first obtained the selected flow interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpInterfaceObservedAt {
    /// The SDK supplied the interface before the open request.
    BeforeOpen,
    /// The SDK supplied the interface after the open completed.
    AfterOpen,
}

/// Source of a site's required interface, independent of the DNS endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SiteLocalTcpAuthority {
    /// The original binding reported by NetworkExtension.
    ApplicationBinding(TcpInterfaceObservedAt),
    /// An interface reported for a flow without an application binding.
    FlowInterface(TcpInterfaceObservedAt),
    /// The interface projected by the original endpoint.
    EndpointInterface,
    /// The original address's explicit scope, without an interface projection.
    AddressScope,
    /// A named or numeric zone on the original URL endpoint.
    UrlZone,
    /// A deployment default used without any native interface or zone.
    ConfiguredDefault,
}

/// Routing facts for a started site-local TCP upstream; no peer or payload data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SiteLocalTcpRoute {
    /// Source of the requirement applied to Network.framework.
    pub authority: SiteLocalTcpAuthority,
    /// Native index of the exact selected interface.
    pub interface_index: NonZeroU32,
}
