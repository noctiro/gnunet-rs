//! Immutable bytes shared between retained blocks and queued output.

use alloc::vec::Vec;
#[cfg(feature = "shared-frame")]
use gnunet_types::Error;
use gnunet_wire::official::OwnedFrame;
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::{FrameStorage, SharedFrame};

pub(super) mod retained;

#[cfg(feature = "shared-frame")]
type Storage = FrameStorage;
#[cfg(not(feature = "shared-frame"))]
type Storage = OwnedFrame;

/// Immutable bytes of a complete local frame or the body of a split delivery.
#[derive(Debug)]
pub struct OutputBytes(Storage);

impl OutputBytes {
    pub(super) fn owned(frame: OwnedFrame) -> Self {
        #[cfg(feature = "shared-frame")]
        let frame = FrameStorage::Unique(frame);
        Self(frame)
    }

    /// Original wire bytes, excluding space hidden before them.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    /// Allocation capacity, including hidden receive headroom.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }

    pub(super) fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Extract an exclusive frame without moving its bytes or disturbing shared storage.
    pub(super) fn take_owned(&mut self) -> Option<OwnedFrame> {
        #[cfg(feature = "shared-frame")]
        let FrameStorage::Unique(frame) = &mut self.0 else {
            return None;
        };
        #[cfg(not(feature = "shared-frame"))]
        let frame = &mut self.0;
        Some(core::mem::replace(frame, OwnedFrame::new(Vec::new())))
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_share_frame(&mut self) -> Result<&SharedFrame, Error> {
        if matches!(self.0, FrameStorage::Unique(_)) {
            drop(self.0.try_share()?);
        }
        match &self.0 {
            FrameStorage::Shared(frame) => Ok(frame),
            FrameStorage::Unique(_) => Err(Error::Conflict),
        }
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_share(&mut self) -> Result<Self, Error> {
        self.0.try_share().map(FrameStorage::Shared).map(Self)
    }

    /// Transfer the original storage to a transport without copying.
    #[cfg(feature = "shared-frame")]
    #[must_use]
    pub fn into_frame(self) -> FrameStorage {
        self.0
    }
}

impl AsRef<[u8]> for OutputBytes {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}
