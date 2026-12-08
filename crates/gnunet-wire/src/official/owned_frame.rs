use alloc::vec::Vec;
use core::{
    fmt, mem,
    ops::{Deref, DerefMut, Range},
};
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

mod input;

pub use input::FrameInput;

/// Mutable owned frame bytes with space before the visible wire suffix.
/// The whole allocation is wiped on drop; ownership does not validate framing.
#[derive(Default)]
pub struct FrameBuffer {
    buffer: Zeroizing<Vec<u8>>,
    start: usize,
}

impl FrameBuffer {
    fn reserve(length: usize, headroom: usize) -> Result<Self, Error> {
        let total = headroom.checked_add(length).ok_or(Error::Overflow)?;
        let mut buffer = Zeroizing::new(Vec::new());
        buffer
            .try_reserve_exact(total)
            .map_err(|_| Error::Capacity)?;
        buffer.resize(headroom, 0);
        Ok(Self {
            buffer,
            start: headroom,
        })
    }

    /// Reserve an empty buffer for a later extent, without initializing spare bytes.
    ///
    /// # Errors
    /// Returns `Capacity` if the requested allocation cannot be reserved.
    pub fn with_capacity(capacity: usize) -> Result<Self, Error> {
        Self::reserve(capacity, 0)
    }

    /// Allocate a zero-filled frame with unexposed prefix space.
    /// Returns `Overflow` for an invalid size or `Capacity` on allocation failure.
    pub fn zeroed(length: usize, headroom: usize) -> Result<Self, Error> {
        let mut frame = Self::reserve(length, headroom)?;
        frame.buffer.resize(headroom + length, 0);
        Ok(frame)
    }

    /// Copy wire bytes into a buffer with zero-filled prefix space.
    /// Returns `Overflow` for an invalid size or `Capacity` on allocation failure.
    pub fn copy_from(bytes: &[u8], headroom: usize) -> Result<Self, Error> {
        Self::copy_with_prefix(bytes, 0, headroom)
    }

    /// Copy a payload after a zero-filled wire prefix and hidden headroom.
    ///
    /// # Errors
    ///
    /// Returns `Overflow` for an invalid size or `Capacity` on allocation failure.
    pub fn copy_with_prefix(bytes: &[u8], prefix: usize, headroom: usize) -> Result<Self, Error> {
        let start = headroom.checked_add(prefix).ok_or(Error::Overflow)?;
        let mut frame = Self::reserve(bytes.len(), start)?;
        frame.start = headroom;
        frame.buffer.extend_from_slice(bytes);
        Ok(frame)
    }

    /// Copy a prefix and payload into one allocation with no hidden headroom.
    /// Returns `Overflow` for an invalid size or `Capacity` on allocation failure.
    pub fn copy_from_parts(prefix: &[u8], payload: &[u8]) -> Result<Self, Error> {
        Self::copy_from_parts_with_headroom(prefix, payload, 0)
    }

    /// Copy two wire slices after space reserved for an outer envelope.
    ///
    /// # Errors
    /// Returns `Overflow` for an invalid size or `Capacity` on allocation failure.
    pub fn copy_from_parts_with_headroom(
        prefix: &[u8],
        payload: &[u8],
        headroom: usize,
    ) -> Result<Self, Error> {
        Self::copy_from_slices(&[prefix, payload], headroom)
    }

    pub(super) fn copy_from_slices(parts: &[&[u8]], headroom: usize) -> Result<Self, Error> {
        let total = parts.iter().try_fold(0_usize, |n, part| {
            n.checked_add(part.len()).ok_or(Error::Overflow)
        })?;
        let mut frame = Self::reserve(total, headroom)?;
        for part in parts {
            frame.buffer.extend_from_slice(part);
        }
        Ok(frame)
    }

    /// The visible frame bytes, excluding any leading allocation space.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.buffer[self.start..]
    }

    /// The same wire suffix for in-place edits.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.buffer[self.start..]
    }

    /// Keep at most `len` bytes from the end of the visible frame in place.
    /// Removed wire bytes are wiped and become hidden headroom.
    pub fn retain_suffix(&mut self, len: usize) {
        let start = self.buffer.len().saturating_sub(len).max(self.start);
        self.buffer[self.start..start].zeroize();
        self.start = start;
    }

    /// Heap storage retained by this owner, including prefix and spare capacity.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.buffer.capacity()
    }

    /// Adjust visible length and headroom within the existing allocation.
    ///
    /// Erases bytes crossing the visibility boundary or leaving the extent.
    /// Newly exposed bytes are initialized to zero; overlapping visible
    /// bytes stay at their original addresses.
    ///
    /// # Errors
    /// Returns `Overflow` or `Capacity` without changing the buffer.
    pub fn try_set_extent(&mut self, length: usize, headroom: usize) -> Result<(), Error> {
        let total = headroom.checked_add(length).ok_or(Error::Overflow)?;
        if total > self.buffer.capacity() {
            return Err(Error::Capacity);
        }
        if total < self.buffer.len() {
            self.buffer[total..].zeroize();
            self.buffer.truncate(total);
        } else {
            self.buffer.resize(total, 0);
        }
        let previous = self.start.min(total);
        self.buffer[previous.min(headroom)..previous.max(headroom)].zeroize();
        self.start = headroom;
        Ok(())
    }

    /// Remove bytes immediately after a fixed prefix and return that prefix
    /// for editing. Only the prefix moves; the suffix stays at its address.
    ///
    /// # Errors
    /// Returns `Overflow` or `Truncated` without changing the frame if the
    /// requested prefix and removal do not fit.
    pub fn remove_after_prefix(
        &mut self,
        prefix_len: usize,
        removed_len: usize,
    ) -> Result<&mut [u8], Error> {
        let end = prefix_len.checked_add(removed_len).ok_or(Error::Overflow)?;
        let region = self.bytes_mut().get_mut(..end).ok_or(Error::Truncated)?;
        region.copy_within(..prefix_len, removed_len);
        region[..removed_len].zeroize();
        self.start += removed_len;
        Ok(&mut self.bytes_mut()[..prefix_len])
    }

    /// Offer the current frame for transfer. The owner becomes empty only if
    /// the recipient detaches the allocation.
    pub fn input(&mut self) -> FrameInput<'_> {
        FrameInput::from_owner(self)
    }

    /// Keep the visible bytes and backing allocation as an immutable frame.
    #[must_use]
    pub fn freeze(self) -> OwnedFrame {
        OwnedFrame(self)
    }
}

impl From<Vec<u8>> for FrameBuffer {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            buffer: Zeroizing::new(bytes),
            start: 0,
        }
    }
}

impl Deref for FrameBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes()
    }
}

impl DerefMut for FrameBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.bytes_mut()
    }
}

impl fmt::Debug for FrameBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBuffer")
            .field("len", &self.len())
            .field("retained_bytes", &self.retained_bytes())
            .finish()
    }
}

/// Immutable original bytes with owned storage that is wiped on drop.
///
/// Storage ownership does not imply successful framing, authentication or I/O.
/// Use [`super::Frame::decode`] when admitting an official GNUnet frame.
pub struct OwnedFrame(FrameBuffer);

impl OwnedFrame {
    /// Freeze caller-owned bytes without allocating or changing their contents.
    pub fn new(bytes: Vec<u8>) -> Self {
        FrameBuffer::from(bytes).freeze()
    }

    /// Freeze a zeroizing buffer, preserving its allocation and drop policy.
    pub fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        FrameBuffer {
            buffer: bytes,
            start: 0,
        }
        .freeze()
    }

    /// Erase the frame and return its original allocation for fresh encoding.
    /// The visible extent and any hidden headroom keep their lengths.
    #[must_use]
    pub fn into_zeroed_buffer(mut self) -> FrameBuffer {
        self.0.buffer.spare_capacity_mut().zeroize();
        self.0.buffer.as_mut_slice().zeroize();
        self.0
    }

    /// Recover exclusive mutable storage, preserving the bytes and their offset.
    #[must_use]
    pub fn into_buffer(self) -> FrameBuffer {
        self.0
    }

    /// Transfer the zeroizing allocation without shifting the visible bytes.
    /// If it contains headroom, return the original frame unchanged.
    pub fn try_into_zeroizing(self) -> Result<Zeroizing<Vec<u8>>, Self> {
        if self.0.start == 0 {
            Ok(self.0.buffer)
        } else {
            Err(self)
        }
    }

    /// Transfer the allocation as a vector of wire bytes. If it has hidden
    /// headroom, the wire suffix moves to the front and the old tail is wiped.
    /// The recipient assumes responsibility for wiping the returned storage.
    #[must_use]
    pub fn into_bytes(mut self) -> Vec<u8> {
        let len = self.len();
        let buffer = &mut self.0.buffer;
        let start = self.0.start;
        if start != 0 {
            buffer.copy_within(start.., 0);
            buffer[len..].zeroize();
            buffer.truncate(len);
        }
        mem::take(&mut **buffer)
    }

    /// Allocate and freeze one exact copy.
    pub fn copy_from(bytes: &[u8]) -> Result<Self, Error> {
        Self::copy_from_parts(bytes, &[])
    }

    /// Copy a prefix and payload into one allocation without staging either part.
    pub fn copy_from_parts(prefix: &[u8], payload: &[u8]) -> Result<Self, Error> {
        FrameBuffer::copy_from_parts(prefix, payload).map(FrameBuffer::freeze)
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_overwrite(&mut self, bytes: &[u8]) -> bool {
        let FrameBuffer { buffer, start } = &mut self.0;
        if bytes.len() > buffer.capacity() - *start {
            return false;
        }
        let end = *start + bytes.len();
        if end <= buffer.len() {
            buffer[*start..end].copy_from_slice(bytes);
            buffer[end..].zeroize();
            buffer.truncate(end);
        } else {
            let (overwritten, appended) = bytes.split_at(buffer.len() - *start);
            buffer[*start..].copy_from_slice(overwritten);
            buffer.extend_from_slice(appended);
        }
        true
    }

    /// Replace the leading `old_prefix` bytes without moving the original suffix
    /// when it has enough headroom and the allocation fits the retention limit.
    /// Otherwise allocate a compact frame. Leading bytes left out of the new
    /// view are wiped. The caller validates the new wire shape.
    ///
    /// # Errors
    /// Invalid offsets, length overflow and capacity refusal leave the frame intact.
    pub fn replace_prefix(
        &mut self,
        old_prefix: usize,
        prefix: &[u8],
        capacity_limit: usize,
    ) -> Result<(), Error> {
        let suffix = self.bytes().get(old_prefix..).ok_or(Error::Truncated)?;
        let len = prefix
            .len()
            .checked_add(suffix.len())
            .ok_or(Error::Overflow)?;
        if len > capacity_limit {
            return Err(Error::Capacity);
        }
        let offset = self.0.start + old_prefix;
        if let Some(start) = offset.checked_sub(prefix.len())
            && self.retained_bytes() <= capacity_limit
        {
            let frame = &mut self.0;
            if start > frame.start {
                frame.buffer[frame.start..start].zeroize();
            }
            frame.buffer[start..offset].copy_from_slice(prefix);
            frame.start = start;
        } else {
            let frame = Self::copy_from_parts(prefix, suffix)?;
            if frame.retained_bytes() > capacity_limit {
                return Err(Error::Capacity);
            }
            *self = frame;
        }
        Ok(())
    }

    /// Keep a range of these wire bytes with a bound on retained allocation size.
    /// An allocation that fits is narrowed in place; otherwise only the selected
    /// bytes are copied. Discarded wire bytes are wiped in either case.
    ///
    /// # Errors
    /// An invalid range or a capacity refusal leaves the original frame intact.
    pub fn retain_range(
        &mut self,
        range: Range<usize>,
        capacity_limit: usize,
    ) -> Result<(), Error> {
        let bytes = self.bytes().get(range.clone()).ok_or(Error::Truncated)?;
        if bytes.len() > capacity_limit {
            return Err(Error::Capacity);
        }
        if self.retained_bytes() > capacity_limit {
            let selected = Self::copy_from(bytes)?;
            if selected.retained_bytes() > capacity_limit {
                return Err(Error::Capacity);
            }
            *self = selected;
        } else {
            let frame = &mut self.0;
            let visible = frame.start;
            let start = visible + range.start;
            let end = visible + range.end;
            frame.buffer[visible..start].zeroize();
            frame.buffer[end..].zeroize();
            frame.buffer.truncate(end);
            frame.start = start;
        }
        Ok(())
    }

    /// Immutable original bytes, independent of any write cursor.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    /// Original wire length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Heap storage retained by the frame, including unused vector capacity.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }

    /// Whether the supplied bytes are empty. An empty buffer is not a frame.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Deref for OwnedFrame {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.bytes()
    }
}

impl AsRef<[u8]> for OwnedFrame {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

impl fmt::Debug for OwnedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedFrame")
            .field("len", &self.len())
            .field("retained_bytes", &self.retained_bytes())
            .finish()
    }
}
