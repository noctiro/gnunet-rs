//! Account for retained packet capacity at the Actor's ownership boundaries.
use gnunet_wire::official::{FrameBuffer, FrameInput};
use std::mem;

pub(super) struct PacketBytes {
    room: usize,
}

impl PacketBytes {
    pub(super) fn new(limit: usize) -> Self {
        Self { room: limit }
    }

    pub(super) fn room(&self) -> usize {
        self.room
    }

    /// Commit a new allocation that already passed the shared byte limit.
    pub(super) fn retain(&mut self, frame: FrameBuffer) -> FrameBuffer {
        self.room -= frame.retained_bytes();
        frame
    }

    pub(super) fn discard(&mut self, frame: &mut FrameBuffer) {
        self.release(mem::take(frame).retained_bytes());
    }

    /// Return the charge for an original allocation that was already dropped.
    pub(super) fn release(&mut self, capacity: usize) {
        self.room += capacity;
    }

    /// Release the charge for a copied or detached frame.
    pub(super) fn try_release<T, E>(
        &mut self,
        frame: &mut FrameBuffer,
        take: impl FnOnce(FrameInput<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let loan = Loan {
            before: frame.retained_bytes(),
            frame,
            budget: self,
        };
        let result = take(loan.frame.input());
        if result.is_ok() {
            *loan.frame = FrameBuffer::default();
        }
        result
    }
}

struct Loan<'a> {
    before: usize,
    frame: &'a mut FrameBuffer,
    budget: &'a mut PacketBytes,
}

impl Drop for Loan<'_> {
    fn drop(&mut self) {
        // A FrameInput can keep or detach this allocation; it cannot grow it.
        self.budget
            .release(self.before - self.frame.retained_bytes());
    }
}
