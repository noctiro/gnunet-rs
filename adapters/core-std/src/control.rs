//! The peer FIFO owns complete TRANSPORT SEND frames until link admission.

use crate::{CONTROL_FRAME_BYTES, Limits};
use gnunet_client::transport as tr;
use gnunet_service_runtime::framing::{Class, OwnedFrame, SendQueue};
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, core::PeerId};
use std::collections::VecDeque;

const CONTROL_RESERVE_FRAMES: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct ControlBudget {
    frames: usize,
    record_bytes: usize,
}

impl ControlBudget {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            frames: limits
                .max_pending_frames
                .saturating_add(CONTROL_RESERVE_FRAMES),
            record_bytes: limits
                .max_pending_bytes
                .saturating_add(CONTROL_RESERVE_FRAMES * CONTROL_FRAME_BYTES),
        }
    }
}

#[derive(Default)]
pub(crate) struct ControlQueue {
    frames: VecDeque<OwnedFrame>,
    record_bytes: usize,
}

impl ControlQueue {
    pub(crate) fn can_generate(&self, budget: ControlBudget) -> bool {
        self.frames.len() < budget.frames
            && CONTROL_FRAME_BYTES <= budget.record_bytes.saturating_sub(self.record_bytes)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.frames.len(), self.record_bytes)
    }

    pub(crate) fn push(&mut self, peer: PeerId, record: &[u8]) -> Result<(), Error> {
        let charge = self
            .record_bytes
            .checked_add(record.len())
            .ok_or(Error::Overflow)?;
        let mut frame = FrameBuffer::copy_with_prefix(record, tr::SEND_PREFIX_LEN, 0)?;
        tr::Request::encode_send_in_place(tr::PeerId(peer.0), 0, frame.bytes_mut())?;
        self.frames.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.frames.push_back(frame.freeze());
        self.record_bytes = charge;
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Hand over the original allocation; a refusal leaves the same head and
    /// byte charge intact. The caller consumes peer credit only on success.
    pub(crate) fn send_one(&mut self, queue: &mut SendQueue<'_, ()>) -> Result<bool, Error> {
        let Some(head) = self.frames.front() else {
            return Ok(false);
        };
        if !queue.capacity(head.len(), Class::Ordinary) {
            return Ok(false);
        }
        let frame = self.frames.pop_front().ok_or(Error::Stale)?;
        let payload_bytes = frame.len() - tr::SEND_PREFIX_LEN;
        if let Err(rejected) = queue.enqueue_owned(frame, (), Class::Ordinary) {
            self.frames.push_front(rejected.value.0);
            return Err(rejected.reason);
        }
        self.record_bytes -= payload_bytes;
        Ok(true)
    }
}
