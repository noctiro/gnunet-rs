//! Select native routes from captured interface addresses.

use super::InterfaceAddress;
use gnunet_types::Error;
use std::{net::SocketAddr, num::NonZeroU32};

/// Select the only usable IPv6 link-local zone in a complete, current snapshot.
/// Multiple addresses on the same interface count as one zone. The caller
/// owns snapshot freshness and decides whether its operation may use this zone.
///
/// # Errors
/// Returns [`Error::Unavailable`] when no usable non-loopback link-local row
/// exists, or [`Error::Conflict`] when zones differ or an eligible row has
/// missing or contradictory zone metadata.
pub fn select_link_local_zone(rows: &[InterfaceAddress]) -> Result<NonZeroU32, Error> {
    let mut selected = None;
    for row in rows {
        if !matches!(row.address, SocketAddr::V6(address) if address.ip().is_unicast_link_local())
            || !row.is_usable()
            || row.is_loopback()
        {
            continue;
        }
        let zone = row.link_local_zone().ok_or(Error::Conflict)?;
        if selected.is_some_and(|prior| prior != zone) {
            return Err(Error::Conflict);
        }
        selected = Some(zone);
    }
    selected.ok_or(Error::Unavailable)
}

impl InterfaceAddress {
    /// Return the observed source on this listener's port when the row can
    /// serve that listener. A wildcard selects its own family. Link-local
    /// IPv6 requires a known zone consistent with the listener and snapshot.
    #[must_use]
    pub fn source_for_listener(&self, listener: SocketAddr) -> Option<SocketAddr> {
        let mut source = self.address;
        if !self.is_usable()
            || source.is_ipv4() != listener.is_ipv4()
            || (!listener.ip().is_unspecified() && source.ip() != listener.ip())
        {
            return None;
        }
        if let (SocketAddr::V6(source), SocketAddr::V6(listener)) = (&mut source, listener)
            && source.ip().is_unicast_link_local()
        {
            let zone = self.link_local_zone()?;
            if let Some(bound_zone) = NonZeroU32::new(listener.scope_id())
                && zone != bound_zone
            {
                return None;
            }
            source.set_scope_id(zone.get());
        }
        source.set_port(listener.port());
        Some(source)
    }

    pub(super) fn link_local_zone(&self) -> Option<NonZeroU32> {
        let SocketAddr::V6(address) = self.address else {
            return None;
        };
        if !address.ip().is_unicast_link_local() {
            return None;
        }
        match (
            NonZeroU32::new(address.scope_id()),
            NonZeroU32::new(self.index),
        ) {
            (Some(zone), Some(index)) if zone != index => None,
            (zone, index) => zone.or(index),
        }
    }
}
