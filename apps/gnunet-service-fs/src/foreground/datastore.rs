//! Dedicated one-request DATASTORE clients for the FS foreground.

use gnunet_client_host::EndpointSource;
use gnunet_datastore_host as ds;
use gnunet_types::Duration as Timeout;

pub(super) struct DatastoreSlot {
    instance: ds::Instance,
    operations: [ds::Slot; 1],
}

impl DatastoreSlot {
    pub(super) fn new() -> Self {
        Self {
            instance: ds::Instance::new(),
            operations: [ds::Slot::new()],
        }
    }

    pub(super) fn client(
        &mut self,
        endpoint: EndpointSource,
        timeout: Timeout,
        io_slice_bytes: usize,
    ) -> Result<ds::Client<'_, '_>, ds::Error> {
        let protocol = ds::ProtocolClient::new(
            &mut self.instance,
            &mut self.operations,
            &mut [],
            ds::ProtocolLimits {
                max_pending: 1,
                max_lifetime: timeout,
                ..ds::ProtocolLimits::default()
            },
        )?;
        let native = ds::Limits::default();
        ds::Client::new(
            protocol,
            endpoint,
            ds::Limits {
                reply_frames: 1,
                reply_bytes: native.frame_bytes,
                io_slice_bytes,
                ..native
            },
        )
    }
}
