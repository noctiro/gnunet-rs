//! Owned native checkpoint chunks backed by the original retained frames.

use super::{
    ArchiveSink, CheckpointSink, Core, Encoder, Error, Fault, Hash, Mode, OwnedSink,
    ResidentOriginal, Selection, SizingSink,
};
use crate::OwnedBytes;
use alloc::vec::Vec;
use core::fmt;
use triomphe::Arc;
use zeroize::Zeroizing;

struct Segment {
    after: usize,
    original: Arc<OwnedBytes>,
}

/// One complete prepared checkpoint with immutable original frames shared with Core.
///
/// The chunks encode the ordinary service archive. They may be written more than
/// once for exact readback. Preparation does not grant a storage receipt.
pub struct StreamedArchive {
    metadata: Zeroizing<Vec<u8>>,
    originals: Vec<Segment>,
    length: usize,
    peer: Option<[u8; 32]>,
}

impl fmt::Debug for StreamedArchive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamedArchive([REDACTED], not committed)")
            .field("bytes", &self.length)
            .field("shared_originals", &self.originals.len())
            .finish()
    }
}

impl StreamedArchive {
    /// Number of serialized bytes, independent of the number of allocations.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.length
    }

    /// Whether there are no bytes to write. A valid checkpoint has a header.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Last observed local peer stored as historical metadata.
    #[must_use]
    pub const fn historical_peer(&self) -> Option<[u8; 32]> {
        self.peer
    }

    /// Recover the contiguous buffer when no original frames were shared.
    ///
    /// # Errors
    /// A segmented image returns itself without allocating or copying.
    pub fn into_contiguous(self) -> Result<Zeroizing<Vec<u8>>, Self> {
        if self.originals.is_empty() {
            Ok(self.metadata)
        } else {
            Err(self)
        }
    }

    /// Visit the serialized image's immutable chunks in file order.
    ///
    /// # Errors
    /// Stops at the first error returned by the writer. The image is unchanged.
    pub fn write_chunks<E>(&self, mut write: impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), E> {
        let mut start = 0;
        for segment in &self.originals {
            write(&self.metadata[start..segment.after])?;
            write(segment.original.expose())?;
            start = segment.after;
        }
        write(&self.metadata[start..])
    }
}

impl<const ROOMS: usize> Core<'_, ROOMS> {
    /// Prepare a bounded native checkpoint without copying shared heap originals.
    ///
    /// First use can share some existing frame allocations and charge their
    /// reference counts to Core. Caller-backed and small originals remain inline.
    /// The immutable result owns its references until storage has finished with
    /// the image and is independent of later Core changes.
    ///
    /// # Errors
    /// Uses the same service-state and serialized size checks as
    /// [`Self::prepare_archive`]. A failure publishes no image.
    pub fn prepare_streamed_archive(&mut self, maximum: usize) -> Result<StreamedArchive, Error> {
        self.prepare_streamed_projection(maximum, None)
    }

    pub(super) fn prepare_streamed_projection(
        &mut self,
        maximum: usize,
        selection: Option<Selection<'_>>,
    ) -> Result<StreamedArchive, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        self.share_archive_originals(selection);
        let mut sizing = Encoder::new(StreamSize {
            total: SizingSink::new(maximum),
            shared_bytes: 0,
            originals: 0,
        });
        self.encode_archive_projected(&mut sizing, selection)?;
        let StreamSize {
            mut total,
            shared_bytes,
            originals: count,
        } = sizing.finish();
        let length = total.position();
        total.exclude(shared_bytes)?;
        let metadata = OwnedSink::new(total)?;
        let mut originals = Vec::<Segment>::new();
        originals
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        let reserved = originals
            .capacity()
            .checked_mul(size_of::<Segment>())
            .and_then(|bytes| bytes.checked_add(metadata.capacity()))
            .ok_or(Fault::Overflow)?;
        if reserved > maximum {
            return Err(Fault::Capacity.into());
        }
        let mut encoder = Encoder::new(ChunkSink {
            metadata,
            originals,
            expected: count,
        });
        self.encode_archive_projected(&mut encoder, selection)?;
        let ChunkSink {
            metadata,
            originals,
            ..
        } = encoder.finish();
        if originals.len() != count {
            return Err(Fault::Conflict.into());
        }
        Ok(StreamedArchive {
            metadata: metadata.into_body()?,
            originals,
            length,
            peer: self.local_peer,
        })
    }

    fn share_archive_originals(&mut self, selection: Option<Selection<'_>>) {
        let budget = self.remaining_bytes();
        let mut remaining = budget;
        for (slot, room) in self.rooms.iter_mut() {
            for (_, node) in room.history.iter_mut() {
                if node.auth.is_some()
                    && node.epoch_indexed
                    && !crate::graph::discourse_kind(node.kind)
                    && !selection.is_some_and(|selection| selection.contains(slot, &node.hash))
                    && let Some(frame) = node.frame.as_mut()
                {
                    remaining -= frame.enable_sharing(remaining, size_of::<Segment>());
                }
            }
        }
        self.used += budget - remaining;
    }
}

struct StreamSize {
    total: SizingSink,
    shared_bytes: usize,
    originals: usize,
}

impl ArchiveSink for StreamSize {
    fn append(&mut self, value: &[u8]) -> Result<(), Error> {
        self.total.append(value)
    }

    fn original(
        &mut self,
        _room: &Hash,
        _hash: &Hash,
        value: ResidentOriginal<'_>,
    ) -> Result<(), Error> {
        self.append(value.bytes)?;
        if value.shared.is_some() {
            // Both totals are bounded by the checked serialized length.
            self.shared_bytes += value.bytes.len();
            self.originals += 1;
        }
        Ok(())
    }
}

impl CheckpointSink for StreamSize {
    fn position(&self) -> usize {
        self.total.position()
    }

    fn fill_count(&mut self, at: usize, count: u64) -> Result<(), Error> {
        self.total.fill_count(at, count)
    }
}

struct ChunkSink {
    metadata: OwnedSink,
    originals: Vec<Segment>,
    expected: usize,
}

impl ArchiveSink for ChunkSink {
    fn append(&mut self, value: &[u8]) -> Result<(), Error> {
        self.metadata.append(value)
    }

    fn original(
        &mut self,
        _room: &Hash,
        _hash: &Hash,
        value: ResidentOriginal<'_>,
    ) -> Result<(), Error> {
        let Some(shared) = value.shared else {
            return self.append(value.bytes);
        };
        if self.originals.len() == self.expected {
            return Err(Fault::Conflict.into());
        }
        self.originals.push(Segment {
            after: self.metadata.position(),
            original: shared.clone(),
        });
        Ok(())
    }
}

impl CheckpointSink for ChunkSink {
    fn position(&self) -> usize {
        self.metadata.position()
    }

    fn fill_count(&mut self, at: usize, count: u64) -> Result<(), Error> {
        self.metadata.fill_count(at, count)
    }
}
