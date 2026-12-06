//! Configured upstreams in reverse preference order.

use crate::storage::{QueryStorage, Table};
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use gnunet_types::Error;

/// Local stable configured server entry, including duplicate addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ServerId(u32);

// Initialized backing outside the occupied prefix; never read as an endpoint.
const UNUSED_ENDPOINT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

pub(super) struct Servers<Q: QueryStorage, const S: usize> {
    entries: Table<Q, SocketAddr, S>,
    len: usize,
}

impl<const N: usize, const S: usize> Servers<[u8; N], S> {
    pub(super) fn inline() -> Self {
        Self::new([UNUSED_ENDPOINT; S])
    }
}

#[cfg(feature = "alloc")]
impl<const S: usize> Servers<alloc::boxed::Box<[u8]>, S> {
    pub(super) fn heap() -> Result<Self, Error> {
        let mut entries = alloc::vec::Vec::new();
        entries.try_reserve_exact(S).map_err(|_| Error::Capacity)?;
        entries.resize(S, UNUSED_ENDPOINT);
        Ok(Self::new(entries))
    }
}

impl<Q: QueryStorage, const S: usize> Servers<Q, S> {
    fn new(entries: Q::Table<SocketAddr, S>) -> Self {
        Self {
            entries: Table::new(entries),
            len: 0,
        }
    }

    // Appending preserves existing retry cursors while making this entry the
    // first choice for new requests.
    pub(super) fn add(&mut self, endpoint: SocketAddr) -> Result<ServerId, Error> {
        let entry = self.entries.get_mut(self.len).ok_or(Error::Capacity)?;
        let id = ServerId(self.len as u32);
        *entry = endpoint;
        self.len += 1;
        Ok(id)
    }

    pub(super) fn replace(&mut self, endpoints: &[SocketAddr]) -> Result<(), Error> {
        let entries = self
            .entries
            .get_mut(..endpoints.len())
            .ok_or(Error::Capacity)?;
        for (entry, &endpoint) in entries.iter_mut().zip(endpoints.iter().rev()) {
            *entry = endpoint;
        }
        self.len = endpoints.len();
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.len = 0;
    }

    fn configured(&self) -> &[SocketAddr] {
        &self.entries[..self.len]
    }

    pub(super) fn endpoints(&self) -> impl ExactSizeIterator<Item = SocketAddr> + '_ {
        self.configured().iter().rev().copied()
    }

    pub(super) fn first(&self) -> Option<ServerId> {
        self.len.checked_sub(1).map(|index| ServerId(index as u32))
    }

    pub(super) fn address(&self, id: ServerId) -> Result<SocketAddr, Error> {
        self.configured()
            .get(id.0 as usize)
            .copied()
            .ok_or(Error::NotReady)
    }

    pub(super) fn route(&self, id: ServerId) -> Result<(SocketAddr, ServerId), Error> {
        let address = self.address(id)?;
        let next = id.0.checked_sub(1).unwrap_or(self.len as u32 - 1);
        Ok((address, ServerId(next)))
    }
}
