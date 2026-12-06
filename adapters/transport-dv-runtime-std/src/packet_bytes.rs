//! Account for retained packet capacity at the Actor's ownership boundaries.
use gnunet_types::Error;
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

    /// Retain a fitting original allocation or a compact copy of the input.
    /// Refusal leaves both the input and the available budget unchanged.
    pub(super) fn try_retain_input(
        &mut self,
        mut input: FrameInput<'_>,
    ) -> Result<FrameBuffer, Error> {
        let frame = input.try_retain(self.room)?.into_buffer();
        Ok(self.retain(frame))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_retention_charges_full_backing_and_copies_only_when_needed() -> Result<(), Error> {
        let packet = [0x15; 112];
        let headroom = 88;
        let mut input = FrameBuffer::with_capacity(headroom + packet.len() + 32)?;
        input.try_set_extent(packet.len(), headroom)?;
        input.copy_from_slice(&packet);
        let pointer = input.as_ptr();
        let capacity = input.retained_bytes();

        let mut short = PacketBytes::new(packet.len() - 1);
        assert!(matches!(
            short.try_retain_input(input.input()),
            Err(Error::Capacity)
        ));
        assert_eq!(short.room(), packet.len() - 1);
        assert_eq!(input.as_ptr(), pointer);

        let mut tight = PacketBytes::new(packet.len());
        let compact = tight.try_retain_input(input.input())?;
        assert_eq!(tight.room(), 0);
        assert_eq!(compact.bytes(), packet);
        assert_ne!(compact.as_ptr(), pointer);
        assert_eq!(input.as_ptr(), pointer);
        assert_eq!(input.retained_bytes(), capacity);

        let mut full = PacketBytes::new(capacity);
        let mut moved = full.try_retain_input(input.input())?;
        assert_eq!(full.room(), 0);
        assert_eq!(moved.bytes(), packet);
        assert_eq!(moved.as_ptr(), pointer);
        assert_eq!(input.retained_bytes(), 0);
        full.discard(&mut moved);
        assert_eq!(full.room(), capacity);
        Ok(())
    }
}
