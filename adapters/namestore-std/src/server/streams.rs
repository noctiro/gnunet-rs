//! Private multiplexing of actual original pure stream outputs.
use gnunet_namestore::{
    Change, Core, Item, Monitor, Prepared, StreamLimits, StreamLoss, StreamProgress, Write,
    ZoneIterator,
};
use gnunet_types::Error;
use gnunet_wire::official::namestore::Response;

mod table;
pub(super) use table::Streams;

pub(super) struct Driver {
    target: Target,
    kind: Kind,
}

enum Kind {
    Iterator { request: u32, owner: ZoneIterator },
    Monitor(MonitorState),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Target(u64);

impl Driver {
    pub const fn target(&self) -> Target {
        self.target
    }
    pub fn request(&self) -> Option<u32> {
        match &self.kind {
            Kind::Iterator { request, .. } => Some(*request),
            Kind::Monitor(_) => None,
        }
    }
    pub fn prepare(&mut self, core: &Core, now: u64) -> Result<StreamProgress, Error> {
        match &mut self.kind {
            Kind::Iterator { owner, .. } => owner.prepare(core, now),
            Kind::Monitor(monitor) => monitor.owner.prepare(core, now),
        }
    }
    pub fn prepared(&self) -> Option<Prepared<'_>> {
        match &self.kind {
            Kind::Iterator { owner, .. } => owner.prepared(),
            Kind::Monitor(monitor) => monitor.owner.prepared(),
        }
    }
    pub fn can_queue(&self, w: &Write) -> Result<(), Error> {
        match &self.kind {
            Kind::Iterator { owner, .. } => owner.can_queue(w),
            Kind::Monitor(monitor) => monitor.owner.can_queue(w),
        }
    }
    pub fn queued(&mut self, w: &Write) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Iterator { owner, .. } => owner.queued(w),
            Kind::Monitor(monitor) => monitor.owner.queued(w),
        }
    }
    pub fn exposed(&mut self, w: &Write) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Iterator { owner, .. } => owner.exposed(w),
            Kind::Monitor(monitor) => monitor.owner.exposed(w),
        }
    }
    pub fn written(&mut self, w: &Write) -> Result<(), Error> {
        match &mut self.kind {
            Kind::Iterator { owner, .. } => owner.written(w),
            Kind::Monitor(monitor) => monitor.owner.written(w),
        }
    }
    pub fn lost(&mut self) -> StreamLoss {
        match &mut self.kind {
            Kind::Iterator { owner, .. } => owner.source_lost(),
            Kind::Monitor(monitor) => monitor.owner.source_lost(),
        }
    }
}

pub(super) struct MonitorState {
    owner: Monitor,
    delivery: Option<Delivery>,
}

enum Delivery {
    OfferAfter(u64),
    QueueBatch,
}

pub(super) enum DeliveryProgress {
    Idle,
    Retried,
    Settled,
}

impl MonitorState {
    fn new(owner: Monitor) -> Self {
        Self {
            owner,
            delivery: None,
        }
    }

    pub(super) fn delivery_pending(&self) -> bool {
        self.delivery.is_some()
    }

    fn offer(&mut self, change: &Change, barrier: bool) -> Result<(), Error> {
        self.delivery = match self.owner.offer(change.clone()) {
            Ok(()) => barrier.then_some(Delivery::QueueBatch),
            Err((Error::Capacity | Error::WouldBlock, _)) => {
                Some(Delivery::OfferAfter(self.owner.queued_revision()))
            }
            Err((error, _)) => return Err(error),
        };
        Ok(())
    }

    pub(super) fn begin_delivery(&mut self, change: &Change, barrier: bool) -> Result<bool, Error> {
        self.offer(change, barrier)?;
        Ok(self.delivery_pending())
    }

    pub(super) fn advance_delivery(
        &mut self,
        change: &Change,
        barrier: bool,
    ) -> Result<DeliveryProgress, Error> {
        let queued = self.owner.queued_revision();
        match self.delivery {
            // Each advance beyond this watermark frees at least one backlog slot.
            Some(Delivery::OfferAfter(previous)) if queued > previous => {
                self.offer(change, barrier)?;
                Ok(if self.delivery_pending() {
                    DeliveryProgress::Retried
                } else {
                    DeliveryProgress::Settled
                })
            }
            Some(Delivery::QueueBatch) if queued >= change.after().revision() => {
                self.delivery = None;
                Ok(DeliveryProgress::Settled)
            }
            _ => Ok(DeliveryProgress::Idle),
        }
    }

    pub(super) fn grant(&mut self, limit: u64) -> Result<(), Error> {
        self.owner.grant(limit)
    }
}

pub(super) fn response<'a>(item: Item<'a>) -> Result<Response<'a>, Error> {
    match item {
        Item::Record { request, query } => Ok(Response::Records {
            rid: request,
            zone: query.zone().view()?,
            label: gnunet_wire::official::namestore::CString::new(query.label())?,
            expires: gnunet_wire::official::AbsoluteTime::from_micros(query.expires()),
            records: query.records()?,
        }),
        Item::End { request } => Ok(Response::End { rid: request }),
        Item::Sync => Ok(Response::MonitorSync),
    }
}
// The aliases remain explicit in the enclosing server's constructor contract.
pub(super) fn validate_limits(limits: StreamLimits) -> Result<(), Error> {
    if limits.changes == 0
        || limits.changes > 4096
        || limits.scan_rows == 0
        || limits.scan_rows > 65535
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
