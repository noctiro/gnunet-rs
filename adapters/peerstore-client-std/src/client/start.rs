//! The original START encoding and its charge against the operation budget.

use super::Origin;
use crate::{Filter, Kind, ipc::Request};
use gnunet_service_runtime::framing::{Class, FrameStorage, OwnedFrame, SendQueue};
use gnunet_types::Error;
use gnunet_wire::official::FrameBuffer;

pub(super) struct Start(Body);

enum Body {
    StoreStaged(OwnedFrame),
    // The physical FIFO owns the bytes. Retain the charge through submission.
    StoreQueued(usize),
    Iteration(FrameStorage),
    Monitor(FrameStorage),
    Released(Kind),
}

impl Start {
    pub(super) fn encode(request: Request<'_>, len: usize) -> Result<(u32, Self), Error> {
        let mut buffer = FrameBuffer::zeroed(len, 0)?;
        request.encode(buffer.bytes_mut())?;
        let frame = buffer.freeze();
        let (rid, body) = match request {
            Request::Store(envelope) => (envelope.rid, Body::StoreStaged(frame)),
            Request::IterateStart(start) => (start.rid, Body::Iteration(frame.into())),
            Request::MonitorStart(start) => (start.rid, Body::Monitor(frame.into())),
            _ => return Err(Error::InvalidInput),
        };
        Ok((rid, Self(body)))
    }

    pub(super) fn kind(&self) -> Kind {
        match self.0 {
            Body::StoreStaged(_) | Body::StoreQueued(_) => Kind::Store,
            Body::Iteration(_) => Kind::Iteration,
            Body::Monitor(_) => Kind::Monitor,
            Body::Released(kind) => kind,
        }
    }

    pub(super) fn charge(&self) -> usize {
        match &self.0 {
            Body::StoreStaged(frame) => frame.len(),
            Body::StoreQueued(bytes) => *bytes,
            Body::Iteration(frame) | Body::Monitor(frame) => frame.len(),
            Body::Released(_) => 0,
        }
    }

    pub(super) fn release(&mut self) -> usize {
        let charge = self.charge();
        self.0 = Body::Released(self.kind());
        charge
    }

    pub(super) fn filter(&self) -> Result<Filter<'_>, Error> {
        let (Body::Iteration(frame) | Body::Monitor(frame)) = &self.0 else {
            return Err(Error::Stale);
        };
        match Request::decode(frame.bytes())? {
            Request::IterateStart(start) => Ok(start.filter),
            Request::MonitorStart(start) => Ok(start.filter),
            _ => Err(Error::Stale),
        }
    }

    pub(super) fn ready_len(&self) -> Result<usize, Error> {
        match self.0 {
            Body::StoreQueued(_) | Body::Released(_) => Err(Error::Stale),
            _ => Ok(self.charge()),
        }
    }

    pub(super) fn enqueue<'id>(
        &mut self,
        mut queue: SendQueue<'_, Origin<'id>>,
        origin: Origin<'id>,
    ) -> Result<(), Error> {
        if let Body::Iteration(frame) | Body::Monitor(frame) = &mut self.0 {
            return queue
                .enqueue_frame(frame.try_share()?.into(), origin, Class::Ordinary)
                .map_err(|rejected| rejected.reason);
        }
        let staged = std::mem::replace(&mut self.0, Body::Released(Kind::Store));
        let Body::StoreStaged(frame) = staged else {
            self.0 = staged;
            return Err(Error::Stale);
        };
        let len = frame.len();
        match queue.enqueue_owned(frame, origin, Class::Ordinary) {
            Ok(()) => {
                self.0 = Body::StoreQueued(len);
                Ok(())
            }
            Err(rejected) => {
                self.0 = Body::StoreStaged(rejected.value.0);
                Err(rejected.reason)
            }
        }
    }
}
