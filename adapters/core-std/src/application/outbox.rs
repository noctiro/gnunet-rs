//! Per-client admission with optional reuse of identical wire bytes.

use super::subscriptions::View;
use crate::Limits;
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame, FrameInput, FrameStorage, HEADER_LEN, MAX_MESSAGE_SIZE, MessageHeader, OwnedFrame,
    SharedFrame,
    core::{ClassOrder, Direction, EncodedResponse, PeerId, Response, TRAFFIC_PREFIX},
};
use std::{collections::VecDeque, task::Waker};

pub(super) struct Outbox {
    frames: VecDeque<FrameStorage>,
    retained: usize,
    link: Waker,
}

impl Outbox {
    pub(super) fn new(link: Waker) -> Self {
        Self {
            frames: VecDeque::new(),
            retained: 0,
            link,
        }
    }

    pub(super) fn schedule_link(&self) {
        self.link.wake_by_ref();
    }

    pub(super) fn emit(
        &mut self,
        response: Response<'_>,
        order: ClassOrder,
        limits: Limits,
    ) -> Result<(), Error> {
        let response = response.prepare(order)?;
        self.enqueue(response.encoded_len(), limits, |capacity| {
            copy_response(&response, capacity, false)
        })
    }

    pub(super) fn fits(&self, size: usize, limits: Limits) -> bool {
        self.frames.len() < limits.max_pending_frames
            && size <= limits.max_pending_bytes.saturating_sub(self.retained)
    }

    fn enqueue(
        &mut self,
        size: usize,
        limits: Limits,
        prepare: impl FnOnce(usize) -> Result<FrameStorage, Error>,
    ) -> Result<(), Error> {
        if !self.fits(size, limits) {
            return Err(Error::WouldBlock);
        }
        self.frames.try_reserve(1).map_err(|_| Error::Capacity)?;
        let frame = prepare(limits.max_pending_bytes - self.retained)?;
        let was_empty = self.frames.is_empty();
        self.retained += frame.retained_bytes();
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
        self.retained -= frame.retained_bytes();
        Some(frame)
    }
}

fn compact(prefix: &[u8], payload: &[u8], capacity: usize) -> Result<OwnedFrame, Error> {
    let frame = OwnedFrame::copy_from_parts(prefix, payload)?;
    if frame.retained_bytes() > capacity {
        return Err(Error::Capacity);
    }
    Ok(frame)
}

fn copy_response(
    response: &EncodedResponse<'_>,
    capacity: usize,
    share: bool,
) -> Result<FrameStorage, Error> {
    let (prefix, payload) = response.parts();
    let frame = compact(prefix, payload, capacity)?;
    if !share {
        return Ok(frame.into());
    }
    // On allocation failure keep the complete first copy and deliver any later
    // copies independently.
    Ok(match SharedFrame::try_new(frame) {
        Ok(shared) => shared.into(),
        Err(rejected) => rejected.value.into(),
    })
}

#[derive(Clone, Copy)]
enum Build {
    Move,
    Share,
    Copy,
}

enum Sharing {
    Direct,
    OneRecipient,
    Pending,
    Ready(SharedFrame),
    Copies,
}

impl Sharing {
    fn frame(
        &mut self,
        capacity: usize,
        build: impl FnOnce(Build) -> Result<FrameStorage, Error>,
    ) -> Result<FrameStorage, Error> {
        match self {
            Self::Ready(frame) if frame.retained_bytes() <= capacity => Ok(frame.clone().into()),
            Self::Ready(frame) => compact(&[], frame.bytes(), capacity).map(Into::into),
            Self::Copies => build(Build::Copy),
            Self::Direct | Self::OneRecipient => build(Build::Move),
            Self::Pending => {
                let frame = build(Build::Share)?;
                *self = match &frame {
                    FrameStorage::Shared(shared) => Self::Ready(shared.clone()),
                    FrameStorage::Unique(_) => Self::Copies,
                };
                Ok(frame)
            }
        }
    }
}

pub(super) enum TrafficBody<'a> {
    Borrowed(Frame<'a>),
    Input {
        header: MessageHeader,
        input: FrameInput<'a>,
    },
}

impl TrafficBody<'_> {
    pub(super) fn header(&self) -> MessageHeader {
        match self {
            Self::Borrowed(frame) => frame.header(),
            Self::Input { header, .. } => *header,
        }
    }

    fn full(
        &mut self,
        direction: Direction,
        peer: PeerId,
        capacity: usize,
        build: Build,
    ) -> Result<FrameStorage, Error> {
        match self {
            Self::Borrowed(frame) => copy_response(
                &EncodedResponse::full_traffic(direction, peer, *frame)?,
                capacity,
                matches!(build, Build::Share),
            ),
            Self::Input { header, input } => {
                let prefix = EncodedResponse::full_traffic_prefix(direction, peer, *header)?;
                if matches!(build, Build::Copy) {
                    return compact(&prefix, input.bytes(), capacity).map(Into::into);
                }
                let share = matches!(build, Build::Share);
                match FrameStorage::try_prepend(input, &prefix, capacity, share) {
                    // A failed share does not detach the input. Keep it to
                    // build copies for other recipients.
                    Err(Error::Capacity) if share => {
                        compact(&prefix, input.bytes(), capacity).map(Into::into)
                    }
                    result => result,
                }
            }
        }
    }
}

pub(super) struct TrafficFanout<'a> {
    direction: Direction,
    peer: PeerId,
    body: TrafficBody<'a>,
    full: Sharing,
    header: Sharing,
}

impl<'a> TrafficFanout<'a> {
    pub(super) fn new(direction: Direction, peer: PeerId, body: TrafficBody<'a>) -> Self {
        Self {
            direction,
            peer,
            body,
            full: Sharing::Direct,
            header: Sharing::Direct,
        }
    }

    fn size(&self, view: View) -> usize {
        TRAFFIC_PREFIX
            + match view {
                View::Full => self.body.header().size(),
                View::Header => HEADER_LEN,
            }
    }

    pub(super) fn consider(&mut self, view: View, outbox: &Outbox, limits: Limits) -> bool {
        let size = self.size(view);
        if size > MAX_MESSAGE_SIZE || !outbox.fits(size, limits) {
            return false;
        }
        let sharing = match view {
            View::Full => &mut self.full,
            View::Header => &mut self.header,
        };
        match sharing {
            Sharing::Direct => *sharing = Sharing::OneRecipient,
            Sharing::OneRecipient => *sharing = Sharing::Pending,
            _ => {}
        }
        matches!(sharing, Sharing::Pending)
    }

    pub(super) fn emit(
        &mut self,
        view: View,
        outbox: &mut Outbox,
        limits: Limits,
    ) -> Result<(), Error> {
        let size = self.size(view);
        if size > MAX_MESSAGE_SIZE {
            return Err(Error::TooLarge);
        }
        match view {
            View::Full => outbox.enqueue(size, limits, |capacity| {
                self.full.frame(capacity, |build| {
                    self.body.full(self.direction, self.peer, capacity, build)
                })
            }),
            View::Header => outbox.enqueue(size, limits, |capacity| {
                self.header.frame(capacity, |build| {
                    copy_response(
                        &EncodedResponse::header_traffic(
                            self.direction,
                            self.peer,
                            self.body.header(),
                        )?,
                        capacity,
                        matches!(build, Build::Share),
                    )
                })
            }),
        }
    }
}
