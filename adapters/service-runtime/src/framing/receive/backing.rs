//! Allocation policy for the erased backing at each receive boundary.

use super::{
    FrameReadError,
    layout::{CACHE_REUSE_BYTES, cache_capacity},
};
use gnunet_wire::official::{FrameBuffer, OwnedFrame};
use std::mem;

#[derive(Clone, Copy)]
pub(super) enum Body {
    Cached,
    Transferable,
}

#[derive(Default)]
pub(super) struct Backing {
    cached: FrameBuffer,
    transferable: FrameBuffer,
}

impl Backing {
    pub(super) fn get(&self, body: Body) -> &FrameBuffer {
        match body {
            Body::Cached => &self.cached,
            Body::Transferable => &self.transferable,
        }
    }

    pub(super) fn get_mut(&mut self, body: Body) -> &mut FrameBuffer {
        self.pair_mut(body).0
    }

    fn pair_mut(&mut self, body: Body) -> (&mut FrameBuffer, &mut FrameBuffer) {
        match body {
            Body::Cached => (&mut self.cached, &mut self.transferable),
            Body::Transferable => (&mut self.transferable, &mut self.cached),
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.cached.retained_bytes() + self.transferable.retained_bytes()
    }

    pub(super) fn trim_idle(&mut self) {
        if self.cached.retained_bytes() > CACHE_REUSE_BYTES {
            self.cached = FrameBuffer::default();
        }
        let spare = mem::take(&mut self.transferable);
        if spare.retained_bytes() <= CACHE_REUSE_BYTES
            && spare.retained_bytes() > self.cached.retained_bytes()
        {
            self.cached = spare;
        }
    }

    pub(super) fn prepare<E: From<FrameReadError>>(
        &mut self,
        body: Body,
        size: usize,
        headroom: usize,
        limit: usize,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Result<&mut [u8], E> {
        let (buffer, spare) = self.pair_mut(body);
        let needed = size + headroom;
        let present = buffer.retained_bytes();
        let reuse = match body {
            Body::Cached => present >= needed,
            Body::Transferable => present == needed,
        };
        if !reuse {
            let spare_bytes = spare.retained_bytes();
            // A transfer must not pin surplus capacity. A cache can borrow
            // the other slot only up to the capacity it would allocate.
            let desired = match body {
                Body::Cached => cache_capacity(needed, limit),
                Body::Transferable => needed,
            };
            if (needed..=desired).contains(&spare_bytes) {
                mem::swap(buffer, spare);
            } else {
                let capacity_limit = limit.min(storage_limit()?);
                if needed > capacity_limit {
                    return Err(FrameReadError::Allocation.into());
                }
                let capacity = desired.min(capacity_limit);
                Self::reserve(buffer, spare, capacity, capacity_limit)?;
            }
        }
        buffer
            .try_set_extent(size, headroom)
            .map_err(|_| FrameReadError::Allocation)?;
        Ok(buffer.bytes_mut())
    }

    fn reserve(
        buffer: &mut FrameBuffer,
        spare: &mut FrameBuffer,
        capacity: usize,
        limit: usize,
    ) -> Result<(), FrameReadError> {
        // Release incompatible storage before allocating its replacement.
        *buffer = FrameBuffer::default();
        if spare.retained_bytes() > limit - capacity {
            *spare = FrameBuffer::default();
        }
        let next = FrameBuffer::with_capacity(capacity).map_err(|_| FrameReadError::Allocation)?;
        if next.retained_bytes() > limit - spare.retained_bytes() {
            return Err(FrameReadError::Allocation);
        }
        *buffer = next;
        Ok(())
    }

    pub(super) fn recycle(&mut self, body: Body, frame: OwnedFrame, limit: usize) {
        let (slot, spare) = self.pair_mut(body);
        if slot.retained_bytes() == 0
            && frame.retained_bytes() <= limit.saturating_sub(spare.retained_bytes())
        {
            *slot = frame.into_zeroed_buffer();
        }
    }

    #[cfg(test)]
    pub(super) fn is_erased(&self) -> bool {
        self.cached
            .iter()
            .chain(self.transferable.iter())
            .all(|&byte| byte == 0)
    }
}
