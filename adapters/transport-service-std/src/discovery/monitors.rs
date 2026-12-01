//! A dormant scope remembers original receipt IDs without retaining an MQ.

use super::{Client, EndpointSource, Error, Instance, NativeLimits, ProtocolError};
use gnunet_peerstore_client_host::MonitorSlot;
use gnunet_resources::try_reserve_bounded;
use std::slice::IterMut;

pub(super) struct Monitors<'id> {
    unused: IterMut<'id, Instance>,
    dormant: Vec<MonitorSlot<'id>>,
    source: EndpointSource,
    native: NativeLimits,
    limit: usize,
}

impl<'id> Monitors<'id> {
    pub(super) fn new(
        instances: &'id mut [Instance],
        source: EndpointSource,
        mut native: NativeLimits,
    ) -> Self {
        native.operations = 1;
        let limit = instances.len();
        Self {
            unused: instances.iter_mut(),
            dormant: Vec::new(),
            source,
            native,
            limit,
        }
    }

    pub(super) fn acquire(&mut self) -> Result<Client<'id>, Error> {
        let source = self.source.duplicate()?;
        if self.dormant.is_empty() {
            // Reserve enough return space for every scope we have adopted.
            let adopted = self.limit - self.unused.len();
            try_reserve_bounded(&mut self.dormant, self.limit, adopted + 1)?;
            let instance = self.unused.next().ok_or(ProtocolError::Capacity)?;
            self.dormant.push(MonitorSlot::new(instance));
        }
        let slot = self.dormant.last_mut().ok_or(ProtocolError::Capacity)?;
        let client = slot.open(source, self.native)?;
        let _vacated = self.dormant.pop();
        Ok(client)
    }

    pub(super) fn recycle(&mut self, client: &mut Client<'id>) -> Result<(), Error> {
        debug_assert!(self.dormant.len() < self.dormant.capacity());
        self.dormant.push(client.park_monitor()?);
        Ok(())
    }

    pub(super) fn close(&mut self) {
        self.dormant = Vec::new();
    }
}
