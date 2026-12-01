use alloc::vec::Vec;
use core::{
    fmt, mem,
    ops::{Deref, DerefMut, Range, RangeInclusive},
};
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

/// One complete input frame, optionally backed by a transferable allocation.
///
/// Framing and role checks still belong to the receiver. Borrow the wire bytes
/// for validation, then take the backing buffer only after admission.
pub struct FrameInput<'a>(InputStorage<'a>);

enum InputStorage<'a> {
    Borrowed(&'a [u8]),
    Transferable {
        buffer: &'a mut Zeroizing<Vec<u8>>,
        headroom: usize,
    },
}

impl<'a> FrameInput<'a> {
    /// Borrow the wire bytes inside an allocation with space before them.
    /// Returns `None` if the supplied headroom leaves no frame bytes.
    pub fn transferable(buffer: &'a mut Zeroizing<Vec<u8>>, headroom: usize) -> Option<Self> {
        (headroom < buffer.len()).then_some(Self(InputStorage::Transferable { buffer, headroom }))
    }

    /// Read the current wire bytes, excluding headroom and any skipped prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            InputStorage::Borrowed(bytes) => bytes,
            InputStorage::Transferable { buffer, headroom } => &buffer[*headroom..],
        }
    }

    pub(crate) fn into_bytes(self) -> &'a [u8] {
        match self.0 {
            InputStorage::Borrowed(bytes) => bytes,
            InputStorage::Transferable { buffer, headroom } => &buffer[headroom..],
        }
    }

    /// Select the inner suffix while keeping any transferable backing storage.
    ///
    /// # Errors
    ///
    /// Returns `Error::Truncated` without changing the view if no suffix remains.
    pub fn skip_prefix(&mut self, bytes: usize) -> Result<(), Error> {
        if bytes >= self.bytes().len() {
            return Err(Error::Truncated);
        }
        match &mut self.0 {
            InputStorage::Borrowed(input) => *input = &input[bytes..],
            InputStorage::Transferable { headroom, .. } => *headroom += bytes,
        }
        Ok(())
    }

    /// Take the zeroizing allocation, including the requested headroom.
    ///
    /// # Errors
    ///
    /// Returns the same input if it is borrowed, the headroom differs, or the
    /// allocation has excess capacity beyond the occupied bytes.
    pub fn take_with_headroom(mut self, requested: usize) -> Result<Zeroizing<Vec<u8>>, Self> {
        match self.take_buffer(requested..=requested, usize::MAX) {
            Some(buffer) => Ok(buffer.buffer),
            None => Err(self),
        }
    }

    /// Detach an exact backing buffer with an allowed wire offset and capacity.
    /// Success empties this view. Refusal leaves the original bytes unchanged.
    pub fn take_buffer(
        &mut self,
        allowed_headroom: RangeInclusive<usize>,
        capacity_limit: usize,
    ) -> Option<FrameBuffer> {
        let (buffer, headroom) = self.exact_buffer()?;
        if !allowed_headroom.contains(&headroom) || buffer.capacity() > capacity_limit {
            return None;
        }
        let buffer = mem::take(buffer);
        self.0 = InputStorage::Borrowed(&[]);
        Some(FrameBuffer {
            buffer,
            start: headroom,
        })
    }

    /// Prepare admission with a bounded immutable owner for the original bytes.
    ///
    /// Suitable backing storage is detached after `admit` succeeds. Otherwise
    /// an exact copy is prepared before admission and the input remains in place.
    /// The limit includes hidden headroom and any unused allocation capacity.
    ///
    /// # Errors
    ///
    /// Capacity and admission errors leave the original input unchanged.
    pub fn try_retain<T>(
        &mut self,
        capacity_limit: usize,
        admit: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<(OwnedFrame, T), Error> {
        if let Some((buffer, start)) = self.exact_buffer()
            && buffer.capacity() <= capacity_limit
        {
            let admitted = admit(&buffer[start..])?;
            let frame = FrameBuffer {
                buffer: mem::take(buffer),
                start,
            };
            self.0 = InputStorage::Borrowed(&[]);
            return Ok((frame.freeze(), admitted));
        }
        let bytes = self.bytes();
        if bytes.len() > capacity_limit {
            return Err(Error::Capacity);
        }
        let frame = OwnedFrame::copy_from(bytes)?;
        if frame.retained_bytes() > capacity_limit {
            return Err(Error::Capacity);
        }
        let admitted = admit(frame.bytes())?;
        Ok((frame, admitted))
    }

    /// Detach the allocation and expose zeroed space immediately before its
    /// original wire bytes. Refusal leaves the original input unchanged.
    pub fn take_buffer_with_prefix(
        &mut self,
        prefix_len: usize,
        capacity_limit: usize,
    ) -> Option<FrameBuffer> {
        let mut frame = self.take_buffer(prefix_len..=usize::MAX, capacity_limit)?;
        frame.start -= prefix_len;
        frame.bytes_mut()[..prefix_len].zeroize();
        Some(frame)
    }

    /// Prepare a draft in leading space and detach the allocation on success.
    ///
    /// The callback receives the requested prefix followed by the original
    /// bytes. It runs only if the allocation has the space and fits the limit.
    ///
    /// # Errors
    ///
    /// A refusing callback must leave the original bytes intact. Its draft
    /// prefix is wiped and the input keeps ownership.
    pub fn try_take_buffer_with_prefix<T, E>(
        &mut self,
        prefix_len: usize,
        capacity_limit: usize,
        prepare: impl FnOnce(&mut [u8]) -> Result<T, E>,
    ) -> Result<Option<(FrameBuffer, T)>, E> {
        let Some((buffer, headroom)) = self.exact_buffer() else {
            return Ok(None);
        };
        let Some(start) = headroom.checked_sub(prefix_len) else {
            return Ok(None);
        };
        if buffer.capacity() > capacity_limit {
            return Ok(None);
        }
        let prepared = match prepare(&mut buffer[start..]) {
            Ok(prepared) => prepared,
            Err(error) => {
                buffer[start..headroom].zeroize();
                return Err(error);
            }
        };
        let frame = FrameBuffer {
            buffer: mem::take(buffer),
            start,
        };
        self.0 = InputStorage::Borrowed(&[]);
        Ok(Some((frame, prepared)))
    }

    fn exact_buffer(&mut self) -> Option<(&mut Zeroizing<Vec<u8>>, usize)> {
        match &mut self.0 {
            InputStorage::Transferable { buffer, headroom }
                if buffer.capacity() == buffer.len() =>
            {
                Some((buffer, *headroom))
            }
            _ => None,
        }
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_reframe<T>(
        &mut self,
        prefix: &[u8],
        capacity_limit: usize,
        prepare: impl FnOnce() -> Result<T, Error>,
    ) -> Result<Option<(T, OwnedFrame)>, Error> {
        let Some((buffer, headroom)) = self.exact_buffer() else {
            return Ok(None);
        };
        let Some(start) = headroom.checked_sub(prefix.len()) else {
            return Ok(None);
        };
        if buffer.capacity() > capacity_limit {
            return Ok(None);
        }
        let prepared = prepare()?;
        let (discard, wire) = buffer.split_at_mut(start);
        discard.zeroize();
        wire[..prefix.len()].copy_from_slice(prefix);
        let frame = FrameBuffer {
            buffer: mem::take(buffer),
            start,
        };
        self.0 = InputStorage::Borrowed(&[]);
        Ok(Some((prepared, frame.freeze())))
    }
}

impl<'a> From<&'a [u8]> for FrameInput<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(InputStorage::Borrowed(bytes))
    }
}

impl fmt::Debug for FrameInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameInput")
            .field("len", &self.bytes().len())
            .finish_non_exhaustive()
    }
}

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
        let total = prefix
            .len()
            .checked_add(payload.len())
            .ok_or(Error::Overflow)?;
        let mut frame = Self::reserve(total, headroom)?;
        frame.buffer.extend_from_slice(prefix);
        frame.buffer.extend_from_slice(payload);
        Ok(frame)
    }

    /// The visible frame bytes, excluding any leading allocation space.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.buffer.get(self.start..).unwrap_or_default()
    }

    /// The same wire suffix for in-place edits.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.buffer.get_mut(self.start..).unwrap_or_default()
    }

    /// Heap storage retained by this owner, including prefix and spare capacity.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.buffer.capacity()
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
        FrameInput::transferable(&mut self.buffer, self.start).unwrap_or_else(|| (&[][..]).into())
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

    /// Transfer the allocation as a vector of wire bytes. If it has hidden
    /// headroom, the wire suffix moves to the front and the old tail is wiped.
    /// The recipient assumes responsibility for wiping the returned storage.
    #[must_use]
    pub fn into_bytes(mut self) -> Vec<u8> {
        let len = self.len();
        let buffer = &mut self.0.buffer;
        let start = buffer.len() - len;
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
        let offset = self.0.buffer.len() - suffix.len();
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
            let visible = frame.buffer.len() - frame.len();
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
