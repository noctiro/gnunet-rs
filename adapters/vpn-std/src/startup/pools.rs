//! Bounded VPN and CADET storage with lazy request and packet backing.
use super::ServiceSettings;
use gnunet_cadet_host::ChannelSlot;
use gnunet_types::Error;
use gnunet_vpn::{
    ClientSlot, FlowSlot, IndexedStorage, LeaseSlot, PacketSlot, RequestStorage, Storage,
};
use std::collections::TryReserveError;

/// Bounded slot storage for one VPN owner and its outbound CADET client.
pub struct Pools {
    clients: Vec<ClientSlot>,
    requests: usize,
    leases: IndexedPool<LeaseSlot>,
    flows: IndexedPool<FlowSlot>,
    channels: Vec<ChannelSlot>,
    packets: Vec<PacketSlot<'static>>,
}

impl Pools {
    pub(super) fn new(settings: &ServiceSettings) -> Result<Self, TryReserveError> {
        let count = settings.small_count + settings.large_count;
        let mut packets = Vec::new();
        packets.try_reserve_exact(count)?;
        packets.resize_with(settings.small_count, || {
            PacketSlot::lazy(settings.small_bytes, settings.small_bytes)
        });
        packets.resize_with(count, || {
            PacketSlot::lazy(settings.large_bytes, settings.small_bytes)
        });
        Ok(Self {
            clients: filled(settings.clients, ClientSlot::new)?,
            requests: settings.requests,
            leases: IndexedPool::new(settings.leases, LeaseSlot::new)?,
            flows: IndexedPool::new(settings.flows, FlowSlot::new)?,
            channels: filled(settings.flows, ChannelSlot::new)?,
            packets,
        })
    }

    /// Lend the pure engine and outbound CADET channel owner their own slots.
    ///
    /// # Errors
    /// Returns an error if the request limit or indexed storage is invalid.
    pub fn split(&mut self) -> Result<(Storage<'_, 'static>, &mut [ChannelSlot]), Error> {
        Ok((
            Storage {
                clients: &mut self.clients,
                requests: RequestStorage::growing(self.requests)?,
                leases: self.leases.borrow()?,
                flows: self.flows.borrow()?,
                packets: &mut self.packets,
            },
            &mut self.channels,
        ))
    }
}

struct IndexedPool<S> {
    slots: Vec<S>,
    order: Vec<u32>,
}

impl<S> IndexedPool<S> {
    fn new(count: usize, make: impl FnMut() -> S) -> Result<Self, TryReserveError> {
        Ok(Self {
            slots: filled(count, make)?,
            order: filled(count, || 0)?,
        })
    }

    fn borrow(&mut self) -> Result<IndexedStorage<'_, S>, Error> {
        IndexedStorage::new(&mut self.slots, &mut self.order)
    }
}

fn filled<T>(count: usize, mut make: impl FnMut() -> T) -> Result<Vec<T>, TryReserveError> {
    let mut items = Vec::new();
    items.try_reserve_exact(count)?;
    items.resize_with(count, &mut make);
    Ok(items)
}
