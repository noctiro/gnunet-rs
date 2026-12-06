//! Checked listener selections for one QUIC or HTTP/3 communicator.

use gnunet_service_runtime::network::{
    BindAttemptError, IpFamilies, IpFamily, listener_socket::BindAddress, validate_portable_unicast,
};
#[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
use gnunet_service_runtime::network::{IpBindPlan, IpBindings};
use std::{
    io,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

/// Nonempty listener selection with native addresses and explicit IPv6 scopes.
///
/// A wildcard occupies its native address family at the bound port. Each selected
/// address opens a separate endpoint under the shared connection budget.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bindings {
    listeners: Box<[BindAddress]>,
    dial_sources: ByDialClass<Option<usize>>,
}

/// Listeners can authorize portable routes or routes on an explicit IPv6 link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DialClass {
    V4,
    V6,
    V6LinkLocal,
}

impl DialClass {
    pub(crate) const fn for_address(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => Self::V6LinkLocal,
            SocketAddr::V6(_) => Self::V6,
        }
    }
}

/// Fixed slots used for requested and resolved dial sources.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ByDialClass<T>([T; 3]);

impl<T> std::ops::Index<DialClass> for ByDialClass<T> {
    type Output = T;

    fn index(&self, class: DialClass) -> &T {
        &self.0[dial_slot(class)]
    }
}

impl<T> std::ops::IndexMut<DialClass> for ByDialClass<T> {
    fn index_mut(&mut self, class: DialClass) -> &mut T {
        &mut self.0[dial_slot(class)]
    }
}

const fn dial_slot(class: DialClass) -> usize {
    match class {
        DialClass::V4 => 0,
        DialClass::V6 => 1,
        DialClass::V6LinkLocal => 2,
    }
}

impl Bindings {
    /// Upper limit on sockets owned by one communicator, across both families.
    pub const MAX_LISTENERS: usize = 32;

    /// Select up to one native listener per family. Port zero lets the OS choose.
    ///
    /// # Errors
    /// Returns `InvalidInput` if the selection is empty or contains an invalid native address.
    pub fn new(ipv4: Option<SocketAddrV4>, ipv6: Option<SocketAddrV6>) -> io::Result<Self> {
        Self::try_from_addresses(
            ipv4.map(SocketAddr::V4)
                .into_iter()
                .chain(ipv6.map(SocketAddr::V6)),
        )
    }

    /// Select multiple native listeners in the given order, retaining each IPv6 scope.
    ///
    /// # Errors
    /// Returns `InvalidInput` if the selection is empty, exceeds [`Self::MAX_LISTENERS`],
    /// has an invalid address or a duplicate, or selects a wildcard and another listener
    /// in the same family on the same fixed port.
    pub fn try_from_addresses(addresses: impl IntoIterator<Item = SocketAddr>) -> io::Result<Self> {
        Self::try_from_entries(addresses.into_iter().map(Ok))
    }

    pub(crate) fn try_from_entries<E: From<io::Error>>(
        addresses: impl IntoIterator<Item = Result<SocketAddr, E>>,
    ) -> Result<Self, E> {
        let mut selected: Vec<BindAddress> = Vec::new();
        for address in addresses {
            if selected.len() == Self::MAX_LISTENERS {
                return Err(invalid("too many communicator listeners").into());
            }
            let address = BindAddress::new(address?)?;
            let socket = address.address();
            for existing in selected.iter().map(|address| address.address()) {
                if socket == existing {
                    return Err(invalid("duplicate communicator listener").into());
                }
                if socket.port() != 0
                    && socket.port() == existing.port()
                    && socket.is_ipv4() == existing.is_ipv4()
                    && (socket.ip().is_unspecified() || existing.ip().is_unspecified())
                {
                    return Err(invalid(
                        "wildcard communicator listener overlaps a fixed port in its family",
                    )
                    .into());
                }
            }
            selected.try_reserve(1).map_err(io::Error::other)?;
            selected.push(address);
        }
        if selected.is_empty() {
            return Err(invalid("select at least one communicator listener").into());
        }
        Ok(Self {
            listeners: selected.into_boxed_slice(),
            dial_sources: ByDialClass::default(),
        })
    }

    /// Select one unspecified address per selected native family.
    #[must_use]
    pub fn wildcard(port: u16, families: IpFamilies) -> Self {
        let v4 = BindAddress::wildcard(port, IpFamily::V4);
        let v6 = BindAddress::wildcard(port, IpFamily::V6);
        Self {
            listeners: match families {
                IpFamilies::V4 => Box::new([v4]),
                IpFamilies::V6 => Box::new([v6]),
                IpFamilies::Both => Box::new([v4, v6]),
            },
            dial_sources: ByDialClass::default(),
        }
    }

    /// Select the original listener used for new dials of its address class.
    /// Match the requested address, including port zero for an ephemeral bind.
    /// An explicitly scoped bind selects the route for IPv6 link-local dials
    /// without a native zone. An explicit destination zone still constrains the
    /// selection. Accepted connections keep their original listener.
    ///
    /// # Errors
    /// Returns `InvalidInput` if the address does not match an original listener.
    pub fn with_dial_source(mut self, address: SocketAddr) -> io::Result<Self> {
        let index = self
            .addresses()
            .position(|requested| requested == address)
            .ok_or_else(|| invalid("dial source must match an original communicator listener"))?;
        self.dial_sources[DialClass::for_address(address)] = Some(index);
        Ok(self)
    }

    /// Iterate over the selected native addresses in their original order.
    pub fn addresses(&self) -> impl ExactSizeIterator<Item = SocketAddr> + '_ {
        self.checked_addresses().map(BindAddress::address)
    }

    fn checked_addresses(&self) -> impl ExactSizeIterator<Item = BindAddress> + '_ {
        self.listeners.iter().copied()
    }
}

impl TryFrom<SocketAddr> for Bindings {
    type Error = io::Error;

    fn try_from(address: SocketAddr) -> io::Result<Self> {
        Self::try_from_addresses([address])
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Explicit listener selections must all bind. Legacy port-only configuration
/// may skip a family if the host cannot create that family's socket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BindPlan {
    Required(Bindings),
    #[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
    Available {
        port: u16,
        families: IpFamilies,
    },
}

impl BindPlan {
    /// A successful bind preserves the requested IP and scope, filling only
    /// the actual port. Every successful available-family plan binds a wildcard.
    pub(crate) fn has_portable_listener(&self) -> bool {
        match self {
            Self::Required(bindings) => bindings
                .addresses()
                .any(|address| validate_portable_unicast(address).is_ok()),
            #[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
            Self::Available { .. } => true,
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Required(bindings) => bindings.listeners.len(),
            #[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
            Self::Available { families, .. } => match families {
                IpFamilies::V4 | IpFamilies::V6 => 1,
                IpFamilies::Both => 2,
            },
        }
    }

    pub(crate) fn dial_sources(&self) -> ByDialClass<Option<usize>> {
        match self {
            Self::Required(bindings) => bindings.dial_sources,
            #[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
            Self::Available { .. } => ByDialClass::default(),
        }
    }

    #[cfg(all(test, feature = "embedded-config"))]
    pub(crate) fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        let (required, available) = match self {
            Self::Required(bindings) => (Some(bindings), None),
            Self::Available { port, families } => {
                (None, Some(IpBindings::wildcard(*port, *families)))
            }
        };
        required
            .into_iter()
            .flat_map(Bindings::addresses)
            .chain(available.into_iter().flat_map(IpBindings::addresses))
    }

    pub(crate) fn try_bind<E>(
        self,
        mut open: impl FnMut(usize, BindAddress) -> Result<(), BindAttemptError<E>>,
    ) -> Result<(), E> {
        match self {
            Self::Required(bindings) => {
                // Reserve fixed ports before the kernel can choose one for a zero-port
                // request. The ordinal preserves declared order after these native binds.
                for ephemeral in [false, true] {
                    for (index, address) in bindings.checked_addresses().enumerate() {
                        if (address.address().port() == 0) == ephemeral {
                            open(index, address).map_err(BindAttemptError::into_error)?;
                        }
                    }
                }
                Ok(())
            }
            #[cfg(any(feature = "embedded-config", all(test, feature = "fresh-tls")))]
            Self::Available { port, families } => {
                let mut next_index = 0;
                IpBindPlan::Available(IpBindings::wildcard(port, families)).try_bind(
                    |address| {
                        let index = next_index;
                        next_index += 1;
                        open(index, BindAddress::wildcard(port, address.into()))
                    },
                    |_, _| {},
                )
            }
        }
    }
}

impl From<Bindings> for BindPlan {
    fn from(bindings: Bindings) -> Self {
        Self::Required(bindings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn fixed_ports_are_opened_first_without_losing_requested_ordinals()
    -> Result<(), Box<dyn std::error::Error>> {
        let requested = [
            "0.0.0.0:0".parse()?,
            "[::]:2086".parse()?,
            "[::1]:0".parse()?,
            "127.0.0.1:2086".parse()?,
            "[::1]:2087".parse()?,
        ];
        let bindings = Bindings::try_from_addresses(requested)?;
        assert!(bindings.addresses().eq(requested));
        let mut opened = Vec::new();
        BindPlan::from(bindings).try_bind::<io::Error>(|index, address| {
            opened.push((index, address.address()));
            Ok(())
        })?;
        assert_eq!(
            opened,
            [1, 3, 4, 0, 2].map(|index| (index, requested[index]))
        );
        Ok(())
    }

    #[test]
    fn public_constructor_validates_native_ipv6_metadata() -> Result<(), Box<dyn std::error::Error>>
    {
        let link_local = SocketAddrV6::new("fe80::1".parse()?, 0, 0, 7);
        let selected = Bindings::new(None, Some(link_local))?;
        assert!(selected.addresses().eq([SocketAddr::V6(link_local)]));
        for invalid in [
            SocketAddrV6::new(*link_local.ip(), link_local.port(), 0, 0),
            SocketAddrV6::new(
                *link_local.ip(),
                link_local.port(),
                1,
                link_local.scope_id(),
            ),
            SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, link_local.scope_id()),
        ] {
            assert_eq!(
                Bindings::try_from(SocketAddr::V6(invalid))
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::InvalidInput),
                "accepted {invalid}",
            );
        }
        assert!(Bindings::new(None, None).is_err());
        Ok(())
    }
}
