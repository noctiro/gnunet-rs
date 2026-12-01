//! Immutable frame storage and byte ranges for the outgoing cursor.

use super::{
    FrameParts, FrameStorage, HEADER_LEN, MAX_MESSAGE_SIZE, OwnedFrame, SharedFrame,
    SharedFrameTail,
    short_frames::{ShortFrame, ShortFrames},
};
use gnunet_types::Error;
use gnunet_wire::official::FrameBuffer;
use zeroize::Zeroizing;

pub(super) enum OutboundFrame {
    Whole(FrameStorage),
    Prefixed(PrefixedFrame),
    Short(ShortFrame),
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

    /// Take a zeroed frame for encoding, allocating only if the spare is empty.
    pub fn prepare(&mut self) -> Result<FrameBuffer, Error> {
        self.buffer
            .take()
            .map_or_else(|| FrameBuffer::zeroed(self.bytes, 0), Ok)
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

/// An immutable official frame with a separately retained, shared payload.
pub struct PrefixedFrame {
    pub(super) prefix: FramePrefix,
    pub(super) suffix: SharedFrameTail,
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
        Ok(Self { prefix, suffix })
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
}

pub(super) enum FramePrefix {
    Unique(Zeroizing<Box<[u8]>>),
    Shared(SharedFrame),
}

impl FramePrefix {
    pub(super) fn copy(prefix: &[u8]) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(prefix.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(prefix);
        if bytes.capacity() == bytes.len() {
            return Ok(Self::Unique(Zeroizing::new(
                std::mem::take(&mut *bytes).into_boxed_slice(),
            )));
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
            Self::Prefixed(_) => None,
            Self::Short(frame) => Some(short.bytes(frame)),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Whole(frame) => frame.len(),
            Self::Prefixed(frame) => frame.encoded_len(),
            Self::Short(frame) => frame.len(),
        }
    }

    // The slab's allocation is accounted for once by the enclosing queue.
    pub(super) fn external_bytes(&self) -> usize {
        match self {
            Self::Whole(frame) => frame.retained_bytes(),
            Self::Prefixed(frame) => frame.retained_bytes(),
            Self::Short(_) => 0,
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
            Self::Prefixed(frame) => {
                let prefix = frame.prefix.bytes();
                let suffix = frame.suffix.bytes();
                if at >= prefix.len() {
                    let first = &suffix[at - prefix.len()..];
                    return (&first[..first.len().min(limit)], &[]);
                }
                let prefix = &prefix[at..];
                if prefix.len() < limit {
                    let count = suffix.len().min(limit - prefix.len());
                    return (prefix, &suffix[..count]);
                }
                prefix
            }
        };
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
