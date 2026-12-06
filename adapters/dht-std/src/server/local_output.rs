//! One native admission at a time, even when the wire body has many recipients.

use super::{
    Error, Fault, Origin,
    locals::{Local, LocalClients},
};
use gnunet_dht::{
    network::NetworkOwner,
    service::{ClientId, Destination, Output},
};
use gnunet_service_runtime::{
    clock::RuntimeClock,
    framing::{Class, FrameStorage, OwnedFrame, SharedFrame},
};
use gnunet_types::Rejected;
use gnunet_wire::official::{FrameBuffer, dht::ipc};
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
}

impl<'id> From<Output<'id>> for Pending<'id> {
    fn from(output: Output<'id>) -> Self {
        let (destination, bytes) = output.into_parts();
        Self {
            destination,
            frame: bytes.into_frame(),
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
        match &mut pending.destination {
            Destination::Block(recipients) => {
                if let Some(admitted) = recipients.try_admit_prefix(|prefix, remaining| {
                    Self::enqueue_owned_prefix(
                        &mut pending.frame,
                        prefix,
                        remaining.is_empty(),
                        local,
                        origin,
                    )
                }) {
                    admitted?;
                    if recipients.is_empty() {
                        *slot = None;
                    }
                    return Ok(());
                }
                let prefix = recipients.try_share_monitor_prefix()?;
                Self::enqueue_monitor(prefix, &mut pending.frame, local, origin)?;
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
                let Self { destination, frame } = slot.take().ok_or(Fault::Stale)?;
                if let Err(rejected) = local.io.enqueue_frame(frame, origin, Class::Ordinary) {
                    *slot = Some(Self {
                        destination,
                        frame: rejected.value.0,
                    });
                    return Err(rejected.reason.into());
                }
            }
        }
        Ok(())
    }

    fn enqueue_owned_prefix(
        frame: &mut FrameStorage,
        prefix: OwnedFrame,
        last: bool,
        local: &mut Local<'id>,
        origin: Origin<'id>,
    ) -> Result<(), Rejected<OwnedFrame>> {
        let payload = if last {
            std::mem::replace(frame, FrameBuffer::default().freeze().into())
        } else if frame.is_empty() {
            FrameBuffer::default().freeze().into()
        } else {
            match frame.try_share() {
                Ok(frame) => frame.into(),
                Err(reason) => {
                    return Err(Rejected {
                        reason,
                        value: prefix,
                    });
                }
            }
        };
        local
            .io
            .send_queue()
            .enqueue_owned_parts(prefix, payload, origin, Class::Ordinary)
            .map_err(|err| {
                let ((prefix, payload), _) = err.value;
                if last {
                    *frame = payload;
                }
                Rejected {
                    reason: err.reason,
                    value: prefix,
                }
            })
    }

    fn enqueue_monitor(
        prefix: &SharedFrame,
        payload: &mut FrameStorage,
        local: &mut Local<'id>,
        origin: Origin<'id>,
    ) -> Result<(), Error> {
        if payload.is_empty() {
            return local
                .io
                .enqueue_frame(prefix.clone().into(), origin, Class::Ordinary)
                .map_err(|rejected| rejected.reason.into());
        }
        local.io.send_queue().enqueue_shared_parts(
            prefix,
            payload.try_share()?,
            origin,
            Class::Ordinary,
        )?;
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
        let mut staged = false;
        let mut blocked = None;
        for lane in [self.preferred, self.preferred.other()] {
            let slot = self.slot(lane);
            if slot.is_none() {
                let output = match lane {
                    Lane::PeerMonitor => owner.take_ready_monitor(),
                    Lane::Local => owner.take_local_output(),
                };
                let Some(output) = output else { continue };
                *slot = Some(Pending::from(output));
                staged = true;
            }
            let (client, len) = slot.as_ref().and_then(Pending::next).ok_or(Fault::Stale)?;
            // The other lane may proceed to a different stream. Keep the
            // first blocked delivery ahead of later frames to its own stream.
            if blocked == Some(client) {
                continue;
            }
            if let Some(target) = locals.destination(client) {
                let local = locals.get_mut(target).ok_or(Fault::Stale)?;
                if !local.io.capacity(len, Class::Ordinary) {
                    if blocked.is_none() {
                        blocked = Some(client);
                        self.preferred = lane;
                    }
                    continue;
                }
                let deadline = local.output_start(clock, lifetime)?;
                local.io.reserve(len, Class::Ordinary)?;
                Pending::enqueue(slot, local)?;
                locals.output_queued(target, deadline)?;
            } else {
                Pending::finish(slot);
            }
            self.preferred = lane.other();
            return Ok(true);
        }
        // Staging releases owner credit even if neither stream can write.
        Ok(staged)
    }
}
