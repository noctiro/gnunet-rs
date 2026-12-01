//! Per-client admission with optional reuse of identical wire bytes.

use super::subscriptions::View;
use crate::{Limits, client_io::ready::Notifier};
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame, FrameStorage, OwnedFrame, SharedFrame,
    core::{ClassOrder, Direction, EncodedResponse, PeerId, Response},
};
use std::collections::VecDeque;

pub(super) struct Outbox {
    frames: VecDeque<FrameStorage>,
    bytes: usize,
    link: Notifier,
}

impl Outbox {
    pub(super) fn new(link: Notifier) -> Self {
        Self {
            frames: VecDeque::new(),
            bytes: 0,
            link,
        }
    }

    pub(super) fn schedule_link(&self) {
        self.link.notify();
    }

    pub(super) fn emit(
        &mut self,
        response: Response<'_>,
        order: ClassOrder,
        limits: Limits,
    ) -> Result<(), Error> {
        self.enqueue(&response.prepare(order)?, limits, &mut Sharing::Direct)
    }

    pub(super) fn fits(&self, size: usize, limits: Limits) -> bool {
        self.frames.len() < limits.max_pending_frames
            && size <= limits.max_pending_bytes.saturating_sub(self.bytes)
    }

    fn enqueue(
        &mut self,
        response: &EncodedResponse<'_>,
        limits: Limits,
        sharing: &mut Sharing,
    ) -> Result<(), Error> {
        let size = response.encoded_len();
        if !self.fits(size, limits) {
            return Err(Error::WouldBlock);
        }
        self.frames.try_reserve(1).map_err(|_| Error::Capacity)?;
        let frame = sharing.frame(response)?;
        let was_empty = self.frames.is_empty();
        self.bytes += size;
        self.frames.push_back(frame);
        if was_empty {
            self.schedule_link();
        }
        Ok(())
    }

    pub(super) fn front(&self) -> Option<&[u8]> {
        self.frames.front().map(FrameStorage::bytes)
    }

    pub(super) fn pop(&mut self) -> Option<FrameStorage> {
        let frame = self.frames.pop_front()?;
        self.bytes -= frame.len();
        Some(frame)
    }
}

enum Sharing {
    Direct,
    OneRecipient,
    Pending,
    Ready(SharedFrame),
}

impl Sharing {
    fn frame(&mut self, response: &EncodedResponse<'_>) -> Result<FrameStorage, Error> {
        if let Self::Ready(frame) = self {
            return Ok(frame.clone().into());
        }
        let (prefix, payload) = response.parts();
        let frame = OwnedFrame::copy_from_parts(prefix, payload)?;
        if !matches!(self, Self::Pending) {
            return Ok(frame.into());
        }
        match SharedFrame::try_new(frame) {
            Ok(shared) => {
                let first = shared.clone().into();
                *self = Self::Ready(shared);
                Ok(first)
            }
            Err(rejected) => {
                // The first complete allocation is still usable. Deliver later
                // copies independently if the sharing metadata cannot be allocated.
                *self = Self::Direct;
                Ok(rejected.value.into())
            }
        }
    }
}

pub(super) struct Fanout<'a> {
    response: Result<EncodedResponse<'a>, Error>,
    sharing: Sharing,
}

impl<'a> Fanout<'a> {
    fn new(response: Result<EncodedResponse<'a>, Error>) -> Self {
        Self {
            response,
            sharing: Sharing::Direct,
        }
    }

    pub(super) fn consider(&mut self, outbox: &Outbox, limits: Limits) {
        let next = match self.sharing {
            Sharing::Direct => Sharing::OneRecipient,
            Sharing::OneRecipient => Sharing::Pending,
            Sharing::Pending | Sharing::Ready(_) => return,
        };
        if self
            .response
            .as_ref()
            .is_ok_and(|response| outbox.fits(response.encoded_len(), limits))
        {
            self.sharing = next;
        }
    }

    pub(super) fn sharing_planned(&self) -> bool {
        matches!(self.sharing, Sharing::Pending)
    }

    pub(super) fn emit(&mut self, outbox: &mut Outbox, limits: Limits) -> Result<(), Error> {
        let response = self.response.as_ref().map_err(|&error| error)?;
        outbox.enqueue(response, limits, &mut self.sharing)
    }
}

pub(super) struct TrafficFanout<'a> {
    direction: Direction,
    peer: PeerId,
    frame: Frame<'a>,
    full: Option<Fanout<'a>>,
    header: Option<Fanout<'a>>,
}

impl<'a> TrafficFanout<'a> {
    pub(super) fn new(direction: Direction, peer: PeerId, frame: Frame<'a>) -> Self {
        Self {
            direction,
            peer,
            frame,
            full: None,
            header: None,
        }
    }

    pub(super) fn view(&mut self, view: View) -> &mut Fanout<'a> {
        match view {
            View::Full => self.full.get_or_insert_with(|| {
                Fanout::new(EncodedResponse::full_traffic(
                    self.direction,
                    self.peer,
                    self.frame,
                ))
            }),
            View::Header => self.header.get_or_insert_with(|| {
                Fanout::new(EncodedResponse::header_traffic(
                    self.direction,
                    self.peer,
                    self.frame.header(),
                ))
            }),
        }
    }
}
