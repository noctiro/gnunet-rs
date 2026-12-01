//! Retained network messages that can transfer their storage to CORE.
use crate::{communicator::INCOMING_PREFIX_LEN, p2p::RELIABLE_HEADER_LEN};
use gnunet_client::transport::RECEIVE_PREFIX_LEN;
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, FrameInput};

// Limit uncharged framing storage per retained message to the largest native
// prefix we remove. Other layouts fall back to an exact CORE-ready allocation.
const MAX_HEADROOM: usize = INCOMING_PREFIX_LEN + RELIABLE_HEADER_LEN;

pub(crate) struct ReceiveBody(FrameBuffer);

impl ReceiveBody {
    pub(crate) fn zeroed(length: usize) -> Result<Self, Error> {
        FrameBuffer::zeroed(length, RECEIVE_PREFIX_LEN).map(Self)
    }

    pub(crate) fn copy_from(bytes: &[u8]) -> Result<Self, Error> {
        FrameBuffer::copy_from(bytes, RECEIVE_PREFIX_LEN).map(Self)
    }

    pub(crate) fn retain(mut input: FrameInput<'_>) -> Result<Self, Error> {
        match input.take_buffer(RECEIVE_PREFIX_LEN..=MAX_HEADROOM, usize::MAX) {
            Some(buffer) => Ok(Self(buffer)),
            None => Self::copy_from(input.bytes()),
        }
    }

    pub(crate) fn input(&mut self) -> Result<FrameInput<'_>, Error> {
        if self.0.is_empty() {
            return Err(Error::Stale);
        }
        Ok(self.0.input())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        self.0.bytes_mut()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
}
