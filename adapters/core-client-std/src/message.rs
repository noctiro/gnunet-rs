//! Immutable application message ownership and transfer from CORE notifications.

use gnunet_service_runtime::framing::{
    FrameInput, FrameStorage, OwnedFrame, ReceiveLayout, ReceiveStorage, SharedFrame,
};
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{
    FrameView,
    core::{MAX_SEND_BYTES, TRAFFIC_PREFIX, message_sequence},
    message_type::{CORE_NOTIFY_INBOUND, CORE_NOTIFY_OUTBOUND},
};

pub(super) const TRAFFIC_STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[
    ReceiveLayout {
        message_type: CORE_NOTIFY_INBOUND,
        headroom: 0,
    },
    ReceiveLayout {
        message_type: CORE_NOTIFY_OUTBOUND,
        headroom: 0,
    },
]);

// Keep small sends on one allocation and a single-buffer socket write.
const INLINE_COPY_LIMIT: usize = 256;

/// Immutable owned CORE application bytes, erased on drop.
#[derive(Debug)]
pub struct Message(FrameStorage);

impl Message {
    /// Lend the original validated message bytes for forwarding.
    ///
    /// Recipients may share the backing allocation without changing the bytes.
    #[must_use]
    pub fn frame_view(&mut self) -> FrameView<'_> {
        self.0.view()
    }

    /// Copy one complete nonempty official message sequence.
    pub fn copy_from(bytes: &[u8]) -> Result<Self, Error> {
        message_sequence(bytes)?;
        OwnedFrame::copy_from(bytes).map(Self::from_frame)
    }

    /// Freeze an existing exact message sequence without copying or reallocating.
    /// Refusal returns the unchanged original Vec; its caller retains erasure duty.
    pub fn try_from_owned(bytes: Vec<u8>) -> Result<Self, Rejected<Vec<u8>>> {
        if let Err(reason) = message_sequence(&bytes) {
            return Err(Rejected {
                value: bytes,
                reason,
            });
        }
        Ok(Self::from_frame(OwnedFrame::new(bytes)))
    }

    /// Adopt a shared allocation containing a complete message sequence.
    ///
    /// # Errors
    /// Invalid message sequences return the original reference unchanged.
    pub fn try_from_shared(frame: SharedFrame) -> Result<Self, Rejected<SharedFrame>> {
        if let Err(reason) = message_sequence(frame.bytes()) {
            return Err(Rejected {
                reason,
                value: frame,
            });
        }
        Ok(Self(frame.into()))
    }

    /// Allocation bytes charged by [`Client::send`](crate::Client::send),
    /// including any hidden receive prefix or unused capacity.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.0.retained_bytes()
    }

    /// Whether this payload size benefits from sharing its allocation with CORE output.
    /// Owners that already retain these bytes can pass them through [`Self::try_from_shared`].
    #[must_use]
    pub const fn prefers_shared_output(payload_bytes: usize) -> bool {
        payload_bytes > INLINE_COPY_LIMIT
    }

    pub(super) fn reserve_send_storage(&mut self) -> Result<(), Error> {
        if matches!(&self.0, FrameStorage::Unique(frame) if Self::prefers_shared_output(frame.len()))
        {
            drop(self.0.try_share()?);
        }
        Ok(())
    }

    pub(super) fn shared_for_output(&self) -> Option<&SharedFrame> {
        match &self.0 {
            FrameStorage::Shared(frame) if Self::prefers_shared_output(frame.bytes().len()) => {
                Some(frame)
            }
            _ => None,
        }
    }

    fn from_frame(frame: OwnedFrame) -> Self {
        Self(frame.into())
    }

    // Called only after CORE has admitted a validated Traffic::Full suffix.
    pub(super) fn from_notification(mut input: FrameInput<'_>) -> Result<Self, Error> {
        let extent = input.bytes().len();
        input.skip_prefix(TRAFFIC_PREFIX)?;
        if input.bytes().len() > MAX_SEND_BYTES {
            return Err(Error::TooLarge);
        }
        if let Some(buffer) = input.take_buffer(TRAFFIC_PREFIX..=TRAFFIC_PREFIX, extent) {
            return Ok(Self::from_frame(buffer.freeze()));
        }
        OwnedFrame::copy_from(input.bytes()).map(Self::from_frame)
    }
}

impl AsRef<[u8]> for Message {
    fn as_ref(&self) -> &[u8] {
        self.0.bytes()
    }
}
