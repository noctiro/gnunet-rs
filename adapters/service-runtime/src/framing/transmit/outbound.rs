//! Immutable frame storage and byte ranges for the outgoing cursor.

use super::short_frames::{ShortFrame, ShortFrames};
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameBuffer, FrameParts, FrameStorage, HEADER_LEN, MAX_MESSAGE_SIZE, OwnedFrame, SharedFrame,
    SharedFrameTail,
};
use zeroize::Zeroizing;

pub(super) enum OutboundFrame {
    Whole(FrameStorage),
    Prefixed(PrefixedFrame),
    PooledPrefix {
        prefix: ShortFrame,
        suffix: SharedFrameTail,
    },
    Short(ShortFrame),
}

/// Visible bytes and allocation capacity outside the queue's short slab.
#[derive(Clone, Copy, Default)]
pub(super) struct BodyBacking {
    capacity: usize,
    visible: usize,
}

impl BodyBacking {
    pub(super) const fn new(visible: usize, capacity: usize) -> Self {
        Self { capacity, visible }
    }

    pub(super) const fn capacity(self) -> usize {
        self.capacity
    }

    pub(super) const fn spare(self) -> usize {
        self.capacity.saturating_sub(self.visible)
    }
}

/// One optional, erased allocation for repeated fixed-size frames. The owner
/// supplies the spare to the write step that may fill it; queues without a
/// spare hold no additional storage.
pub struct FixedFrameSpare {
    bytes: usize,
    buffer: Option<FrameBuffer>,
}

impl FixedFrameSpare {
    /// Start empty. Only separate, compact, unique frames of this size can fill it.
    /// Returns `InvalidInput` for sizes outside the official frame range.
    pub fn new(bytes: usize) -> Result<Self, Error> {
        if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&bytes) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            bytes,
            buffer: None,
        })
    }

    /// Take a compact zeroed frame for encoding, allocating if the spare is empty.
    /// A compact frame needs no backing allowance when admitted later.
    pub fn prepare(&mut self) -> Result<FrameBuffer, Error> {
        if let Some(buffer) = self.buffer.take() {
            return Ok(buffer);
        }
        let buffer = FrameBuffer::zeroed(self.bytes, 0)?;
        if buffer.retained_bytes() != self.bytes {
            return Err(Error::Capacity);
        }
        Ok(buffer)
    }

    pub(super) fn recover(&mut self, frame: OutboundFrame) {
        if self.buffer.is_none()
            && let OutboundFrame::Whole(FrameStorage::Unique(frame)) = frame
            && frame.len() == self.bytes
            && frame.retained_bytes() == self.bytes
        {
            self.buffer = Some(frame.into_zeroed_buffer());
        }
    }
}

/// An immutable official frame with a separately retained payload.
pub struct PrefixedFrame {
    prefix: FramePrefix,
    suffix: FrameSuffix,
}

impl PrefixedFrame {
    /// Copy a complete wire prefix while retaining the original shared payload.
    /// The prefix must declare the combined wire length in its common header.
    ///
    /// # Errors
    /// Rejects invalid framing, an empty payload or insufficient storage.
    pub fn copy_prefix(prefix: &[u8], suffix: impl Into<SharedFrameTail>) -> Result<Self, Error> {
        let suffix = suffix.into();
        FrameParts::new(prefix, suffix.bytes())?;
        Self::new(FramePrefix::copy(prefix)?, suffix)
    }

    pub(super) fn new(prefix: FramePrefix, suffix: SharedFrameTail) -> Result<Self, Error> {
        if suffix.bytes().is_empty() {
            return Err(Error::InvalidInput);
        }
        prefix
            .retained_bytes()
            .checked_add(suffix.retained_bytes())
            .ok_or(Error::Overflow)?;
        Ok(Self {
            prefix,
            suffix: FrameSuffix::Shared(suffix),
        })
    }

    // Admission has checked the wire extent and the total backing capacity.
    // Keep the FIFO row compact by retaining an exact boxed prefix and a
    // suffix vector with no hidden offset. Other layouts can be copied whole.
    pub(super) fn try_adopt(
        prefix: OwnedFrame,
        suffix: FrameStorage,
    ) -> Result<Self, (OwnedFrame, FrameStorage)> {
        if prefix.retained_bytes() != prefix.len() {
            return Err((prefix, suffix));
        }
        let prefix = match prefix.try_into_zeroizing() {
            Ok(bytes) => bytes,
            Err(frame) => return Err((frame, suffix)),
        };
        let suffix = match suffix {
            FrameStorage::Shared(frame) => FrameSuffix::Shared(frame.into()),
            FrameStorage::Unique(frame) => match frame.try_into_zeroizing() {
                Ok(bytes) => FrameSuffix::Unique(bytes),
                Err(frame) => return Err((OwnedFrame::from_zeroizing(prefix), frame.into())),
            },
        };
        Ok(Self {
            prefix: FramePrefix::compact(prefix),
            suffix,
        })
    }

    /// Complete original wire length.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.prefix.bytes().len() + self.suffix.bytes().len()
    }

    /// Full capacity of the prefix and payload allocations, including spare bytes.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.prefix.retained_bytes() + self.suffix.retained_bytes()
    }

    pub(in crate::framing) fn slices(&self) -> [&[u8]; 2] {
        [self.prefix.bytes(), self.suffix.bytes()]
    }
}

enum FrameSuffix {
    Unique(Zeroizing<Vec<u8>>),
    Shared(SharedFrameTail),
}

impl FrameSuffix {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Unique(bytes) => bytes,
            Self::Shared(tail) => tail.bytes(),
        }
    }

    fn retained_bytes(&self) -> usize {
        match self {
            Self::Unique(bytes) => bytes.capacity(),
            Self::Shared(tail) => tail.retained_bytes(),
        }
    }
}

pub(super) enum FramePrefix {
    Unique(Zeroizing<Box<[u8]>>),
    Shared(SharedFrame),
}

impl FramePrefix {
    // Only called when length and capacity match, so boxing does not reallocate.
    fn compact(mut bytes: Zeroizing<Vec<u8>>) -> Self {
        Self::Unique(Zeroizing::new(
            std::mem::take(&mut *bytes).into_boxed_slice(),
        ))
    }

    pub(super) fn copy(prefix: &[u8]) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(prefix.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(prefix);
        if bytes.capacity() == bytes.len() {
            return Ok(Self::compact(bytes));
        }
        // Keep any allocation expressed by the allocator; boxing could reallocate.
        let frame = OwnedFrame::from_zeroizing(bytes);
        SharedFrame::try_new(frame)
            .map(Self::Shared)
            .map_err(|r| r.reason)
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Unique(bytes) => bytes,
            Self::Shared(frame) => frame.bytes(),
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        match self {
            Self::Unique(bytes) => bytes.len(),
            Self::Shared(frame) => frame.retained_bytes(),
        }
    }
}

impl OutboundFrame {
    pub(super) fn contiguous<'a>(&'a self, short: &'a ShortFrames) -> Option<&'a [u8]> {
        match self {
            Self::Whole(frame) => Some(frame.bytes()),
            Self::Prefixed(_) | Self::PooledPrefix { .. } => None,
            Self::Short(frame) => Some(short.bytes(frame)),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Whole(frame) => frame.len(),
            Self::Prefixed(frame) => frame.encoded_len(),
            Self::PooledPrefix { prefix, suffix } => prefix.len() + suffix.bytes().len(),
            Self::Short(frame) => frame.len(),
        }
    }

    // The slab's allocation is accounted for once by the enclosing queue.
    pub(super) fn backing(&self) -> BodyBacking {
        match self {
            Self::Whole(frame) => BodyBacking::new(frame.len(), frame.retained_bytes()),
            Self::Prefixed(frame) => BodyBacking::new(frame.encoded_len(), frame.retained_bytes()),
            Self::PooledPrefix { suffix, .. } => {
                BodyBacking::new(suffix.bytes().len(), suffix.retained_bytes())
            }
            Self::Short(_) => BodyBacking::default(),
        }
    }

    // The cursor is relative to the entire frame. The second slice is nonempty
    // only when this write crosses the prefix boundary.
    pub(super) fn window<'a>(
        &'a self,
        short: &'a ShortFrames,
        at: usize,
        limit: usize,
    ) -> (&'a [u8], &'a [u8]) {
        let first = match self {
            Self::Whole(frame) => &frame.bytes()[at..],
            Self::Short(frame) => &short.bytes(frame)[at..],
            Self::Prefixed(frame) => return split_window(frame.slices(), at, limit),
            Self::PooledPrefix { prefix, suffix } => {
                return split_window([short.bytes(prefix), suffix.bytes()], at, limit);
            }
        };
        (&first[..first.len().min(limit)], &[])
    }
}

fn split_window([prefix, suffix]: [&[u8]; 2], at: usize, limit: usize) -> (&[u8], &[u8]) {
    if at < prefix.len() {
        let rest = &prefix[at..];
        let first = &rest[..rest.len().min(limit)];
        let count = (limit - first.len()).min(suffix.len());
        (first, &suffix[..count])
    } else {
        let first = &suffix[at - prefix.len()..];
        (&first[..first.len().min(limit)], &[])
    }
}

impl From<FrameStorage> for OutboundFrame {
    fn from(frame: FrameStorage) -> Self {
        Self::Whole(frame)
    }
}

impl From<OwnedFrame> for OutboundFrame {
    fn from(frame: OwnedFrame) -> Self {
        Self::Whole(frame.into())
    }
}

impl From<PrefixedFrame> for OutboundFrame {
    fn from(frame: PrefixedFrame) -> Self {
        Self::Prefixed(frame)
    }
}
