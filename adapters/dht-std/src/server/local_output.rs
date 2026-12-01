//! One native admission at a time, even when the wire body has many recipients.

use super::{
    Error, Fault, Origin,
    locals::{Local, LocalClients},
};
use gnunet_dht::{
    network::NetworkOwner,
    service::{BlockDelivery, ClientId, Destination, Output},
};
use gnunet_service_runtime::{
    clock::RuntimeClock,
    framing::{Class, FrameStorage, OwnedFrame, SharedFrame},
};
use gnunet_wire::official::dht::ipc;
use std::time::Duration;

#[derive(Clone, Copy, Default)]
enum Lane {
    #[default]
    PeerMonitor,
    Local,
}

impl Lane {
    fn other(self) -> Self {
        match self {
            Self::PeerMonitor => Self::Local,
            Self::Local => Self::PeerMonitor,
        }
    }
}

struct Pending<'id> {
    destination: Destination<'id>,
    frame: FrameStorage,
    monitor_prefix: Option<SharedFrame>,
}

impl<'id> From<Output<'id>> for Pending<'id> {
    fn from(output: Output<'id>) -> Self {
        let (destination, bytes) = output.into_parts();
        Self {
            destination,
            frame: bytes.into_frame(),
            monitor_prefix: None,
        }
    }
}

impl<'id> Pending<'id> {
    fn next(&self) -> Option<(ClientId<'id>, usize)> {
        let len = self.frame.len();
        match &self.destination {
            Destination::Client(directed) => Some((directed.client(), len)),
            Destination::Monitors(recipients) => recipients.front().map(|client| (client, len)),
            Destination::Block(recipients) => recipients
                .front()
                .map(|delivery| (delivery.client(), delivery.prefix().len() + len)),
        }
    }

    fn finish(slot: &mut Option<Self>) {
        let Some(pending) = slot.as_mut() else {
            return;
        };
        let empty = match &mut pending.destination {
            Destination::Client(_) => true,
            Destination::Monitors(recipients) => {
                recipients.pop_front();
                recipients.is_empty()
            }
            Destination::Block(recipients) => {
                recipients.advance();
                recipients.is_empty()
            }
        };
        if empty {
            *slot = None;
        }
    }

    fn enqueue(slot: &mut Option<Self>, local: &mut Local<'id>) -> Result<(), Error> {
        let pending = slot.as_mut().ok_or(Fault::Stale)?;
        let origin = Origin {
            client: local.token,
        };
        match &pending.destination {
            Destination::Block(recipients) => {
                let delivery = recipients.front().ok_or(Fault::Stale)?;
                Self::enqueue_block(
                    delivery,
                    &mut pending.frame,
                    &mut pending.monitor_prefix,
                    local,
                    origin,
                )?;
                Self::finish(slot);
            }
            Destination::Monitors(recipients) if recipients.len() > 1 => {
                let frame = pending.frame.try_share()?;
                local
                    .io
                    .enqueue_frame(frame.into(), origin, Class::Ordinary)
                    .map_err(|e| e.reason)?;
                Self::finish(slot);
            }
            _ => {
                let Self {
                    destination,
                    frame,
                    monitor_prefix,
                } = slot.take().ok_or(Fault::Stale)?;
                if let Err(rejected) = local.io.enqueue_frame(frame, origin, Class::Ordinary) {
                    *slot = Some(Self {
                        destination,
                        frame: rejected.value.0,
                        monitor_prefix,
                    });
                    return Err(rejected.reason.into());
                }
            }
        }
        Ok(())
    }

    fn enqueue_block(
        delivery: BlockDelivery<'_, 'id>,
        payload: &mut FrameStorage,
        monitor_prefix: &mut Option<SharedFrame>,
        local: &mut Local<'id>,
        origin: Origin<'id>,
    ) -> Result<(), Error> {
        let prefix = delivery.prefix();
        let shared = match delivery {
            BlockDelivery::Monitor { recipients, .. } => {
                // Only the final monitor run repeats the same prefix.
                if recipients > 1 && monitor_prefix.is_none() {
                    let prefix = OwnedFrame::copy_from(prefix)?;
                    *monitor_prefix = Some(SharedFrame::try_new(prefix).map_err(|err| err.reason)?);
                }
                monitor_prefix.as_ref()
            }
            BlockDelivery::Result { .. } => None,
        };
        if payload.is_empty() {
            return match shared {
                Some(prefix) => local
                    .io
                    .enqueue_frame(prefix.clone().into(), origin, Class::Ordinary)
                    .map_err(|rejected| rejected.reason.into()),
                None => local
                    .io
                    .enqueue_copy(prefix, origin, Class::Ordinary)
                    .map_err(Into::into),
            };
        }
        let promoted;
        let payload = match payload {
            FrameStorage::Shared(frame) => &*frame,
            frame => {
                promoted = frame.try_share()?;
                &promoted
            }
        };
        let mut queue = local.io.send_queue();
        match shared {
            Some(prefix) => queue.enqueue_shared_parts(prefix, payload, origin, Class::Ordinary)?,
            None => queue.enqueue_prefixed(prefix, payload, origin, Class::Ordinary)?,
        }
        Ok(())
    }
}

/// One handed-off output group per lane. Each native FIFO owns its own credit
/// and cursor for the shared bytes.
#[derive(Default)]
pub(super) struct LocalOutput<'id> {
    peer_monitor: Option<Pending<'id>>,
    local: Option<Pending<'id>>,
    preferred: Lane,
}

impl<'id> LocalOutput<'id> {
    fn slot(&mut self, lane: Lane) -> &mut Option<Pending<'id>> {
        match lane {
            Lane::PeerMonitor => &mut self.peer_monitor,
            Lane::Local => &mut self.local,
        }
    }

    fn next_lane(&mut self, owner: &mut NetworkOwner<'id>) -> Option<(Lane, bool)> {
        for lane in [self.preferred, self.preferred.other()] {
            let slot = self.slot(lane);
            if slot.is_some() {
                return Some((lane, false));
            }
            let output = match lane {
                Lane::PeerMonitor => owner.take_ready_monitor(),
                Lane::Local => owner.take_local_output(),
            };
            if let Some(output) = output {
                *slot = Some(Pending::from(output));
                return Some((lane, true));
            }
        }
        None
    }

    pub(super) fn prune(&mut self, owner: &NetworkOwner<'id>, disconnected: Option<ClientId<'id>>) {
        for slot in [&mut self.peer_monitor, &mut self.local] {
            if let Some(pending) = slot
                && (disconnected.is_some_and(|client| !pending.destination.disconnect(client))
                    || !owner.retain_monitor_recipients(&mut pending.destination))
            {
                *slot = None;
            }
        }
    }

    pub(super) fn cancel_query(&mut self, client: ClientId<'id>, request: ipc::Stop<'_>) {
        if let Some(pending) = &mut self.local
            && !pending.destination.cancel_query(client, request)
        {
            self.local = None;
        }
    }

    pub(super) fn advance(
        &mut self,
        owner: &mut NetworkOwner<'id>,
        locals: &mut LocalClients<'id>,
        clock: &dyn RuntimeClock,
        lifetime: Duration,
    ) -> Result<bool, Error> {
        let Some((lane, staged)) = self.next_lane(owner) else {
            return Ok(false);
        };
        // Backpressure holds the same original destination; alternate after one
        // recipient enters its FIFO (or its physical connection has retired).
        self.preferred = lane;
        let slot = self.slot(lane);
        let pending = slot.as_ref().ok_or(Fault::Stale)?;
        let (client, len) = pending.next().ok_or(Fault::Stale)?;
        if let Some(target) = locals.destination(client) {
            let local = locals.get_mut(target).ok_or(Fault::Stale)?;
            if !local.io.capacity(len, Class::Ordinary) {
                // Staging releases pure output credit even while this native
                // FIFO is full. Give retained input another scheduling turn.
                return Ok(staged);
            }
            let deadline = local.output_start(clock, lifetime)?;
            local.io.reserve(len, Class::Ordinary)?;
            Pending::enqueue(slot, local)?;
            locals.output_queued(target, deadline)?;
        } else {
            Pending::finish(slot);
        }
        self.preferred = lane.other();
        Ok(true)
    }
}
