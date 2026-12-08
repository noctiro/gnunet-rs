//! Bounded local provenance for discovery hints and their provisional routes.
use super::{Discovered, Interface, Row};
use crate::socket::{DatagramSocket, PeerTarget};
use gnunet_resources::{PackedSlot as Slot, try_reserve_bounded, validate_array_capacity};
use gnunet_service_runtime::network::{LinkLocalEndpoint, link_local_zone, numeric_label};
use gnunet_types::Error;
use gnunet_udp_communicator_core::PeerId;
use std::{net::SocketAddr, num::NonZeroU64, time::Duration};

#[derive(Clone, Copy)]
pub(crate) struct Scoped {
    peer: PeerId,
    target: PeerTarget,
    socket: usize,
    interface: Interface,
}

impl Scoped {
    /// The original default socket is immutable for its communicator. The
    /// receive address supplies the interface; the snapshot corroborates it.
    pub(crate) fn observed(
        peer: PeerId,
        target: PeerTarget,
        socket: usize,
        native: &DatagramSocket,
        rows: &[Row],
    ) -> Option<Self> {
        if !native.local_address().ip().is_unspecified() || !native.owns_target(target) {
            return None;
        }
        let zone = link_local_zone(target.address())?;
        let interface = rows.iter().map(|row| row.interface).find(|row| {
            row.index == zone.get()
                && matches!(row.source, SocketAddr::V6(source)
                        if source.ip().is_unicast_link_local() && source.flowinfo() == 0
                            && (source.scope_id() == 0 || source.scope_id() == zone.get()))
        })?;
        Some(Self {
            peer,
            target,
            socket,
            interface,
        })
    }

    pub(crate) const fn target(self) -> PeerTarget {
        self.target
    }

    pub(crate) const fn socket(self) -> usize {
        self.socket
    }

    fn matches(self, peer: PeerId, address: SocketAddr, socket: usize) -> bool {
        self.peer == peer && self.socket == socket && self.target.address() == address
    }

    fn conflicts(self, peer: PeerId, address: SocketAddr) -> bool {
        let original = self.target.address();
        self.peer == peer
            && original != address
            && numeric_label(original) == numeric_label(address)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct QueueLease {
    pub(crate) slot: Slot,
    pub(crate) generation: u64,
}

#[derive(Clone, Copy)]
struct Hint {
    notice: Discovered,
    scope: Option<Scoped>,
    until: u64,
}

struct Flight {
    serial: u64,
    hint: Hint,
}

struct Route {
    scope: Scoped,
    until: u64,
    admission: Admission,
}

enum Admission {
    Available,
    Leased(QueueLease),
    Consumed,
}

impl Admission {
    fn revoke(&mut self, retire: &mut impl FnMut(QueueLease)) {
        if let Self::Leased(lease) = std::mem::replace(self, Self::Consumed) {
            retire(lease);
        }
    }
}

pub(crate) struct Validations {
    waiting: Option<Hint>,
    flight: Option<Flight>,
    serial: u64,
    routes: Vec<Route>,
    maximum: usize,
    lifetime_us: NonZeroU64,
    next_route_deadline: Option<u64>,
}

impl Validations {
    pub(crate) fn new(maximum: usize, lifetime: Duration) -> Result<Self, Error> {
        validate_array_capacity::<Route>(maximum)?;
        let lifetime_us = u64::try_from(lifetime.as_micros())
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(Error::InvalidInput)?;
        Ok(Self {
            waiting: None,
            flight: None,
            serial: 0,
            routes: Vec::new(),
            maximum,
            lifetime_us,
            next_route_deadline: None,
        })
    }

    pub(crate) fn stage(
        &mut self,
        notice: Discovered,
        scope: Option<Scoped>,
        now: u64,
    ) -> Result<(), Error> {
        if self.waiting.is_some_and(|hint| now < hint.until) {
            return Err(Error::Capacity);
        }
        let until = now
            .checked_add(self.lifetime_us.get())
            .filter(|until| *until != u64::MAX)
            .ok_or(Error::Overflow)?;
        self.waiting = Some(Hint {
            notice,
            scope,
            until,
        });
        Ok(())
    }

    pub(crate) fn begin(&mut self, now: u64) -> Result<Option<(u64, Discovered, u64)>, Error> {
        if self
            .flight
            .as_ref()
            .is_some_and(|flight| now < flight.hint.until)
        {
            return Ok(None);
        }
        let Some(hint) = self.waiting.take().filter(|hint| now < hint.until) else {
            return Ok(None);
        };
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        self.serial = serial;
        self.flight = Some(Flight { serial, hint });
        Ok(Some((serial, hint.notice, hint.until)))
    }

    pub(crate) fn is_current(&self, serial: u64) -> bool {
        self.flight
            .as_ref()
            .is_some_and(|flight| flight.serial == serial)
    }

    pub(crate) fn written(&mut self, serial: u64, now: u64, mut retire: impl FnMut(QueueLease)) {
        if !self.is_current(serial) {
            return;
        }
        self.expire(now, &mut retire);
        let Some(flight) = self.flight.take().filter(|flight| now < flight.hint.until) else {
            return;
        };
        let Some(scope) = flight.hint.scope else {
            return;
        };
        if self.routes.iter().any(|route| {
            route
                .scope
                .matches(scope.peer, scope.target.address(), scope.socket)
        }) {
            // Further copies of this signed broadcast cannot renew the same
            // provisional endpoint or restart a consumed admission.
            return;
        }
        let retained = try_reserve_bounded(&mut self.routes, self.maximum, 1).is_ok();
        for route in &mut self.routes {
            if route.scope.conflicts(scope.peer, scope.target.address())
                && (!retained || matches!(route.admission, Admission::Leased(_)))
            {
                // Stop SEND on an existing provisional QID as well as CREATE.
                // If there is no room for the conflicting observation, the
                // retained row must still stop authorizing even a new queue.
                route.admission.revoke(&mut retire);
            }
        }
        if retained {
            self.routes.push(Route {
                scope,
                until: flight.hint.until,
                admission: Admission::Available,
            });
            self.next_route_deadline = Some(
                self.next_route_deadline
                    .map_or(flight.hint.until, |old| old.min(flight.hint.until)),
            );
        }
    }

    pub(crate) fn resolve(
        &self,
        peer: PeerId,
        target: LinkLocalEndpoint,
        now: u64,
    ) -> Result<Option<Scoped>, Error> {
        let mut matching = self.routes.iter().filter(|route| {
            now < route.until
                && route.scope.peer == peer
                && target.matches(route.scope.target.address())
        });
        let Some(first) = matching.next() else {
            return Ok(None);
        };
        if matching.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(matches!(first.admission, Admission::Available).then_some(first.scope))
    }

    pub(crate) fn install_lease(&mut self, scope: Scoped, lease: QueueLease) -> Result<(), Error> {
        let route = self
            .routes
            .iter_mut()
            .find(|route| {
                route
                    .scope
                    .matches(scope.peer, scope.target.address(), scope.socket)
                    && route.scope.interface == scope.interface
            })
            .ok_or(Error::Stale)?;
        if !matches!(route.admission, Admission::Available) {
            return Err(Error::Conflict);
        }
        route.admission = Admission::Leased(lease);
        Ok(())
    }

    pub(crate) fn authenticated(
        &mut self,
        peer: PeerId,
        target: SocketAddr,
        socket: usize,
        mut retire: impl FnMut(QueueLease),
    ) {
        self.routes.retain_mut(|route| {
            if route.scope.matches(peer, target, socket) {
                false // The exact native path is now authenticated.
            } else if route.scope.conflicts(peer, target) {
                route.admission.revoke(&mut retire);
                false
            } else {
                true
            }
        });
        // A stale earlier alarm is harmless; expire recomputes it once.
    }

    pub(crate) fn next_wakeup(&self) -> Option<u64> {
        self.next_route_deadline
    }

    pub(crate) fn expire(&mut self, now: u64, mut retire: impl FnMut(QueueLease)) {
        if self
            .next_route_deadline
            .is_none_or(|deadline| now < deadline)
        {
            return;
        }
        self.next_route_deadline = None;
        self.routes.retain_mut(|route| {
            if now >= route.until {
                route.admission.revoke(&mut retire);
                false
            } else {
                self.next_route_deadline = Some(
                    self.next_route_deadline
                        .map_or(route.until, |old| old.min(route.until)),
                );
                true
            }
        });
    }

    pub(crate) fn revoke(&mut self, mut retire: impl FnMut(QueueLease)) {
        self.waiting = None;
        self.flight = None;
        for mut route in self.routes.drain(..) {
            route.admission.revoke(&mut retire);
        }
        self.next_route_deadline = None;
    }
}
