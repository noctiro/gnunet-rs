//! Zeroizing storage for short frames copied or encoded by the send queue.

use gnunet_types::Error;
use gnunet_wire::official::HEADER_LEN;
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

// Covers short ACKs, status frames and empty replies.
const MAX_POOLED_BYTES: usize = 16;
const LINK_BYTES: usize = size_of::<u32>();

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct ShortLength(u8);

impl ShortLength {
    const MIN: Self = Self(HEADER_LEN as u8);

    fn new(bytes: usize) -> Option<Self> {
        (HEADER_LEN..=MAX_POOLED_BYTES)
            .contains(&bytes)
            .then_some(Self(bytes as u8))
    }

    fn bytes(self) -> usize {
        usize::from(self.0)
    }
}

/// Only the send queue owns this handle; it moves through the FIFO without
/// moving or copying any of the actual frame bytes.
pub(super) struct ShortFrame {
    slot: NonZeroU32,
    length: ShortLength,
}

impl ShortFrame {
    pub(super) fn len(&self) -> usize {
        self.length.bytes()
    }
}

/// Lazy slab with a free list in the already cleared cells.
pub(super) struct ShortFrames {
    cells: Zeroizing<Box<[u8]>>,
    free: Option<NonZeroU32>,
    width: ShortLength,
}

impl Default for ShortFrames {
    fn default() -> Self {
        Self {
            cells: Zeroizing::new(Box::default()),
            free: None,
            width: ShortLength::MIN,
        }
    }
}

impl ShortFrames {
    pub(super) fn retained_bytes(&self) -> usize {
        self.cells.len()
    }

    pub(super) fn bytes(&self, frame: &ShortFrame) -> &[u8] {
        let at = offset(frame.slot, self.width);
        &self.cells[at..at + frame.len()]
    }

    pub(super) fn reserve(&mut self, bytes: usize, frame_limit: usize) -> Result<(), Error> {
        self.ensure_slot(bytes, frame_limit).map(|_| ())
    }

    fn ensure_slot(&mut self, bytes: usize, frame_limit: usize) -> Result<ShortLength, Error> {
        let length = ShortLength::new(bytes).ok_or(Error::InvalidInput)?;
        if self.free.is_none() || length > self.width {
            self.grow(length, frame_limit)?;
        }
        Ok(length)
    }

    /// Offer a short slot. If the slab cannot hold it, an exact frame allocation can still fit.
    pub(super) fn stage(&mut self, bytes: usize, frame_limit: usize) -> Option<Draft<'_>> {
        let length = self.ensure_slot(bytes, frame_limit).ok()?;
        let slot = self.free?;
        let at = offset(slot, self.width);
        let cell = &mut self.cells[at..at + self.width.bytes()];
        let next = NonZeroU32::new(u32::from_ne_bytes([cell[0], cell[1], cell[2], cell[3]]));
        // All other bytes of this vacant cell were cleared on release.
        cell[..LINK_BYTES].fill(0);
        Some(Draft {
            free: &mut self.free,
            cell,
            next,
            slot,
            length,
            committed: false,
        })
    }

    pub(super) fn release(&mut self, frame: ShortFrame) {
        let at = offset(frame.slot, self.width);
        let cell = &mut self.cells[at..at + self.width.bytes()];
        cell.zeroize();
        write_link(cell, self.free);
        self.free = Some(frame.slot);
    }

    #[cold]
    fn grow(&mut self, length: ShortLength, frame_limit: usize) -> Result<(), Error> {
        let old_width = self.width.bytes();
        let old = self.cells.len() / old_width;
        let width = self.width.max(length);
        let stride = width.bytes();
        let limit = frame_limit.min(u32::MAX as usize);
        let target = if self.free.is_some() && old <= limit {
            old
        } else if old < limit {
            old.saturating_mul(2).max(1).min(limit)
        } else {
            return Err(Error::Capacity);
        };
        let bytes = target.checked_mul(stride).ok_or(Error::Capacity)?;
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(bytes)
            .map_err(|_| Error::Capacity)?;
        if cells.capacity() != bytes {
            // Avoid an infallible reallocation when boxing spare capacity.
            return Err(Error::Capacity);
        }
        cells.resize(bytes, 0);
        let mut cells = Zeroizing::new(cells.into_boxed_slice());
        if old_width == stride {
            cells[..self.cells.len()].copy_from_slice(&self.cells);
        } else {
            for (old_cell, widened) in self
                .cells
                .chunks_exact(old_width)
                .zip(cells.chunks_exact_mut(stride))
            {
                widened[..old_width].copy_from_slice(old_cell);
            }
        }
        for (offset, cell) in cells.chunks_exact_mut(stride).enumerate().skip(old) {
            let next = if offset + 1 < target {
                NonZeroU32::new((offset + 2) as u32)
            } else {
                None
            };
            write_link(cell, next);
        }
        // Changing allocations always wipes the full previous slab.
        self.cells = cells;
        self.width = width;
        if target > old {
            self.free = NonZeroU32::new((old + 1) as u32);
        }
        Ok(())
    }
}

fn offset(slot: NonZeroU32, width: ShortLength) -> usize {
    (slot.get() as usize - 1) * width.bytes()
}

fn write_link(cell: &mut [u8], slot: Option<NonZeroU32>) {
    cell[..LINK_BYTES].copy_from_slice(&slot.map_or(0, NonZeroU32::get).to_ne_bytes());
}

/// A draft never leaves a dirty vacant cell, even if its encoder unwinds.
pub(super) struct Draft<'a> {
    free: &'a mut Option<NonZeroU32>,
    cell: &'a mut [u8],
    next: Option<NonZeroU32>,
    slot: NonZeroU32,
    length: ShortLength,
    committed: bool,
}

impl Draft<'_> {
    pub(super) fn bytes(&mut self) -> &mut [u8] {
        &mut self.cell[..self.length.bytes()]
    }

    pub(super) fn commit(mut self) -> ShortFrame {
        *self.free = self.next;
        self.committed = true;
        ShortFrame {
            slot: self.slot,
            length: self.length,
        }
    }
}

impl Drop for Draft<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.cell.zeroize();
            write_link(self.cell, self.next);
        }
    }
}
