//! Bounded ownership of encoded monitor replies, from capture to delivery.

use alloc::collections::VecDeque;
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque};
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, FrameStorage, OwnedFrame, transport_monitor::Response};

#[derive(Clone, Copy)]
pub(super) struct Budget {
    pub(super) frames: usize,
    pub(super) bytes: usize,
}

pub(super) struct Pending {
    frames: VecDeque<FrameStorage>,
    retained: usize,
    budget: Budget,
}

impl Pending {
    pub(super) fn new(budget: Budget) -> Self {
        Self {
            frames: VecDeque::new(),
            retained: 0,
            budget,
        }
    }

    fn check_bytes(&self, additional: usize) -> Result<usize, Error> {
        let total = self
            .retained
            .checked_add(additional)
            .ok_or(Error::Overflow)?;
        (total <= self.budget.bytes)
            .then_some(total)
            .ok_or(Error::Capacity)
    }

    // Reserve before encoding or cloning a frame. The reservation never moves
    // or publishes queue entries and is consumed by the next push.
    pub(super) fn reserve_frame(&mut self, wire_bytes: usize) -> Result<(), Error> {
        self.check_bytes(wire_bytes)?;
        try_reserve_bounded_deque(&mut self.frames, self.budget.frames, 1)
    }

    pub(super) fn push_reserved(&mut self, frame: FrameStorage) -> Result<(), Error> {
        let retained = self.check_bytes(frame.retained_bytes())?;
        debug_assert!(self.frames.len() < self.frames.capacity());
        self.frames.push_back(frame);
        self.retained = retained;
        Ok(())
    }

    pub(super) fn push(&mut self, response: Response<'_>) -> Result<(), Error> {
        let size = response.encoded_len()?;
        self.reserve_frame(size)?;
        self.push_reserved(encode(response, size)?.into())
    }

    pub(super) fn append(&mut self, mut newer: Self) -> Result<(), Error> {
        let retained = self.check_bytes(newer.retained)?;
        try_reserve_bounded_deque(&mut self.frames, self.budget.frames, newer.frames.len())?;
        self.frames.append(&mut newer.frames);
        self.retained = retained;
        Ok(())
    }

    pub(super) fn pop(&mut self) -> Option<FrameStorage> {
        let frame = self.frames.pop_front()?;
        self.retained -= frame.retained_bytes();
        reclaim_sparse_deque(&mut self.frames);
        Some(frame)
    }

    pub(super) fn clear(&mut self) {
        self.frames = VecDeque::new();
        self.retained = 0;
    }
}

pub(super) fn encode(response: Response<'_>, size: usize) -> Result<OwnedFrame, Error> {
    let mut frame = FrameBuffer::zeroed(size, 0)?;
    response.encode(frame.bytes_mut())?;
    Ok(frame.freeze())
}
