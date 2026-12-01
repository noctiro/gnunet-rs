//! Immutable service bindings resolved when a CADET channel is accepted.

use super::{Family, Protocol, Service, Target};
use alloc::vec::Vec;
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(super) enum Route {
    Internet(Family),
    Service(BoundPort),
    Dns,
}

impl Route {
    pub(super) fn original(self, ports: &ServicePorts<'_>) -> Target {
        match self {
            Self::Internet(family) => Target::Internet(family),
            Self::Service(port) => Target::Service(ports.bindings[port.0].first.port),
            Self::Dns => Target::Dns,
        }
    }
}

/// Index into one engine's fixed service configuration.
#[derive(Clone, Copy)]
pub(super) struct BoundPort(usize);

struct Binding<'cfg> {
    first: &'cfg Service,
    other: Option<&'cfg Service>,
}

pub(super) struct ServicePorts<'cfg> {
    bindings: Vec<Binding<'cfg>>,
}

impl<'cfg> ServicePorts<'cfg> {
    pub(super) fn new(services: &'cfg [Service]) -> Result<Self, Error> {
        let mut bindings = Vec::new();
        bindings
            .try_reserve_exact(services.len())
            .map_err(|_| Error::Capacity)?;
        for service in services {
            if !matches!(service.protocol, Protocol::Tcp | Protocol::Udp) {
                return Err(Error::Conflict);
            }
            bindings.push(Binding {
                first: service,
                other: None,
            });
        }
        bindings.sort_unstable_by_key(|binding| &binding.first.port);
        let mut conflict = false;
        bindings.dedup_by(|next, kept| {
            if next.first.port != kept.first.port {
                return false;
            }
            if kept.other.is_some() || next.first.protocol == kept.first.protocol {
                conflict = true;
            } else {
                kept.other = Some(next.first);
            }
            true
        });
        if conflict {
            return Err(Error::Conflict);
        }
        Ok(Self { bindings })
    }

    pub(super) fn bind(&self, hash: &[u8; 64]) -> Result<BoundPort, Error> {
        self.bindings
            .binary_search_by(|binding| binding.first.port.cmp(hash))
            .map(BoundPort)
            .map_err(|_| Error::NotFound)
    }

    pub(super) fn select(
        &self,
        route: Route,
        protocol: Option<Protocol>,
    ) -> Result<&'cfg Service, Error> {
        let Route::Service(port) = route else {
            return Err(Error::PermissionDenied);
        };
        let binding = &self.bindings[port.0];
        match protocol {
            None if binding.other.is_some() => Err(Error::Conflict),
            None => Ok(binding.first),
            Some(protocol) if binding.first.protocol == protocol => Ok(binding.first),
            Some(protocol) => binding
                .other
                .filter(|service| service.protocol == protocol)
                .ok_or(Error::NotFound),
        }
    }
}
