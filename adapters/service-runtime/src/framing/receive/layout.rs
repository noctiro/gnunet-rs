//! Selection of reusable or transferable backing from a validated header.

use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE, MessageHeader, MessageType};

// Keep a small cache warm between frames; release larger caches when idle.
pub(in crate::framing) const CACHE_REUSE_BYTES: usize = 4 * 1024;

pub(super) fn cache_capacity(size: usize, limit: usize) -> usize {
    size.next_power_of_two().min(limit)
}

/// Match a complete wire header against one transferable receive layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveLayout {
    message_type: MessageType,
    headroom: usize,
    minimum_frame_bytes: usize,
    maximum_frame_bytes: usize,
}

impl ReceiveLayout {
    /// Read matching frames with a body into a frame-sized allocation for handoff.
    /// The reader's configured frame limit still applies.
    #[must_use]
    pub const fn exact(message_type: MessageType) -> Self {
        Self::bounded(message_type, 0, MAX_MESSAGE_SIZE)
    }

    /// Transfer matching frames larger than the idle cache.
    #[must_use]
    pub const fn large(message_type: MessageType, headroom: usize) -> Self {
        Self {
            message_type,
            headroom,
            minimum_frame_bytes: CACHE_REUSE_BYTES + 1,
            maximum_frame_bytes: MAX_MESSAGE_SIZE,
        }
    }

    /// Transfer matching frames that have a body and fit the inclusive wire
    /// limit. Headroom counts against the reader's combined allocation bound.
    #[must_use]
    pub const fn bounded(
        message_type: MessageType,
        headroom: usize,
        max_frame_bytes: usize,
    ) -> Self {
        Self {
            message_type,
            headroom,
            minimum_frame_bytes: HEADER_LEN + 1,
            maximum_frame_bytes: max_frame_bytes,
        }
    }
}

/// How the receive cursor stores completed input.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReceiveStorage {
    /// Reuse one bounded buffer between bodies.
    #[default]
    Reuse,
    /// Cache small bodies and allocate large bodies separately so they can be
    /// moved to an admitted consumer. Combined RX capacity stays bounded.
    TransferLarge,
    /// Transfer the selected frame types and extents when their layouts fit the RX bound.
    TransferSelected(&'static [ReceiveLayout]),
}

impl ReceiveStorage {
    pub(super) fn headroom(self, header: MessageHeader, limit: usize) -> Option<usize> {
        let size = header.size();
        match self {
            Self::TransferLarge => (size > CACHE_REUSE_BYTES).then_some(0),
            Self::TransferSelected(layouts) => {
                let layout = layouts.iter().find(|layout| {
                    layout.message_type == header.message_type()
                        && (layout.minimum_frame_bytes..=layout.maximum_frame_bytes).contains(&size)
                })?;
                (layout.headroom <= limit.checked_sub(size)?).then_some(layout.headroom)
            }
            Self::Reuse => None,
        }
    }
}
