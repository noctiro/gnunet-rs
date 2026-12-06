//! Limit concurrent BOX authentication and retained receipts across all neighbours.

use super::packet_bytes::PacketBytes;
use gnunet_transport::dv;
use gnunet_transport_dv_crypto::{OpenBuffers, Opened, ReleasedBuffer, Task, cache::ReceiveEpoch};
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, HEADER_LEN, MAX_MESSAGE_SIZE};
use std::{fmt, mem, num::NonZeroUsize};
use zeroize::Zeroize;

const OVERHEAD: usize = dv::BOX_PREFIX + dv::PAYLOAD_PREFIX;
const MIN_FRAME_BYTES: usize = OVERHEAD + HEADER_LEN;

fn check_frame_ceiling(frame_bytes: usize) -> Result<(), Error> {
    if (MIN_FRAME_BYTES..=MAX_MESSAGE_SIZE).contains(&frame_bytes) {
        Ok(())
    } else {
        Err(Error::InvalidInput)
    }
}

/// Bounds for the original ingress allocations retained as plaintext.
#[derive(Clone, Copy, Debug)]
pub struct ReceivePlan {
    slots: NonZeroUsize,
    frame_bytes: usize,
}

impl ReceivePlan {
    /// Set the maximum concurrent BOX receipts and complete frame size.
    pub fn new(slots: NonZeroUsize, frame_bytes: usize) -> Result<Self, Error> {
        check_frame_ceiling(frame_bytes)?;
        Ok(Self { slots, frame_bytes })
    }

    /// Use original ingress allocations. No second pool is allocated.
    #[must_use]
    pub const fn buffers(self) -> ReceiveBuffers<'static, 'static> {
        ReceiveBuffers {
            frame_bytes: self.frame_bytes,
            pool: Pool::Owned {
                limit: self.slots,
                held: 0,
            },
        }
    }
}

enum Pool<'scratch, 'out> {
    Borrowed {
        scratch: &'scratch mut [u8],
        idle: Vec<&'out mut [u8]>,
    },
    Owned {
        limit: NonZeroUsize,
        held: usize,
    },
}

/// BOX receive capacity with either original Actor frames or caller slices.
pub struct ReceiveBuffers<'scratch, 'out> {
    frame_bytes: usize,
    pool: Pool<'scratch, 'out>,
}

impl fmt::Debug for ReceiveBuffers<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveBuffers")
            .field("frame_bytes", &self.frame_bytes)
            .finish_non_exhaustive()
    }
}

impl<'scratch, 'out> ReceiveBuffers<'scratch, 'out> {
    /// Admit independent caller slices. At least one output fits a maximum
    /// frame; smaller slices can serve smaller frames without allocating.
    pub fn borrowed(
        frame_bytes: usize,
        scratch: &'scratch mut [u8],
        buffers: Vec<&'out mut [u8]>,
    ) -> Result<Self, Error> {
        check_frame_ceiling(frame_bytes)?;
        if scratch.len() < frame_bytes - dv::BOX_PREFIX
            || buffers.iter().any(|buffer| buffer.len() < HEADER_LEN)
            || !buffers
                .iter()
                .any(|buffer| buffer.len() >= frame_bytes - OVERHEAD)
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            frame_bytes,
            pool: Pool::Borrowed {
                scratch,
                idle: buffers,
            },
        })
    }

    pub(super) fn supports_ceiling(&self, frame_bytes: usize) -> bool {
        (MIN_FRAME_BYTES..=self.frame_bytes).contains(&frame_bytes)
    }

    /// Select one slot without taking its buffer or consuming capacity. An
    /// expired task or a material miss can leave both the slot and input alone.
    pub(super) fn reserve(&mut self, frame_bytes: usize) -> Result<Option<Slot<'_, 'out>>, Error> {
        let message_bytes = frame_bytes
            .checked_sub(OVERHEAD)
            .filter(|bytes| *bytes >= HEADER_LEN)
            .ok_or(Error::Truncated)?;
        if frame_bytes > self.frame_bytes {
            return Err(Error::TooLarge);
        }
        Ok(match &mut self.pool {
            Pool::Borrowed { scratch, idle } => idle
                .iter()
                .position(|body| body.len() >= message_bytes)
                .map(|at| Reserved::Borrowed { scratch, idle, at }),
            Pool::Owned { limit, held } => (*held < limit.get()).then_some(Reserved::Owned(held)),
        }
        .map(Slot))
    }

    pub(super) fn recycle(
        &mut self,
        buffer: ReleasedBuffer<'out>,
        packet_bytes: &mut PacketBytes,
    ) -> Result<(), Error> {
        match (&mut self.pool, buffer) {
            (Pool::Borrowed { idle, .. }, ReleasedBuffer::Borrowed(body)) => idle.push(body),
            (Pool::Owned { held, .. }, ReleasedBuffer::Owned { capacity }) => {
                *held = held.checked_sub(1).ok_or(Error::Conflict)?;
                packet_bytes.release(capacity);
            }
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }

    pub(super) fn close(&mut self) {
        if let Pool::Borrowed { scratch, idle } = &mut self.pool {
            scratch.zeroize();
            for body in idle {
                body.zeroize();
            }
        }
    }

    pub(super) fn take_borrowed(&mut self) -> Vec<&'out mut [u8]> {
        match &mut self.pool {
            Pool::Borrowed { idle, .. } => mem::take(idle),
            Pool::Owned { .. } => Vec::new(),
        }
    }
}

pub(super) struct Slot<'pool, 'out>(Reserved<'pool, 'out>);

enum Reserved<'pool, 'out> {
    Borrowed {
        scratch: &'pool mut [u8],
        idle: &'pool mut Vec<&'out mut [u8]>,
        at: usize,
    },
    Owned(&'pool mut usize),
}

impl<'out> Slot<'_, 'out> {
    pub(super) fn open<'source, 'id>(
        self,
        opener: ReceiveEpoch<'_, 'source, 'id>,
        task: Task<'source, 'id>,
        now: u64,
        frame: &mut FrameBuffer,
        packet_bytes: &mut PacketBytes,
    ) -> Result<Opened<'source, 'id, 'out>, Error> {
        match self.0 {
            Reserved::Borrowed { scratch, idle, at } => {
                let request = task.prepare_open(dv::BoxPacket::decode(frame)?, now)?;
                let buffers = OpenBuffers::separate(scratch, idle.swap_remove(at));
                match opener.open_recover(request, now, buffers) {
                    Ok(opened) => {
                        packet_bytes.discard(frame);
                        Ok(opened)
                    }
                    Err(failure) => {
                        let error = failure.error();
                        idle.push(failure.recycle());
                        Err(error)
                    }
                }
            }
            Reserved::Owned(held) => {
                let capacity = frame.retained_bytes();
                match opener.open_frame(task, now, mem::take(frame)) {
                    Ok(opened) => {
                        *held += 1;
                        Ok(opened)
                    }
                    Err(error) => {
                        packet_bytes.release(capacity);
                        Err(error)
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
