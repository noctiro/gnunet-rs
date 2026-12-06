//! Retained network messages that can transfer their storage to CORE.
use crate::{communicator::INCOMING_PREFIX_LEN, p2p::RELIABLE_HEADER_LEN};
use gnunet_client::transport::RECEIVE_PREFIX_LEN;
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, FrameInput};

// Retain the native communicator wrapper and an optional reliability header;
// compact other layouts so a small pending payload cannot pin a large prefix.
const MAX_NATIVE_HEADROOM: usize = INCOMING_PREFIX_LEN + RELIABLE_HEADER_LEN;

pub(crate) struct ReceiveBody(FrameBuffer);

impl ReceiveBody {
    pub(crate) fn zeroed(length: usize) -> Result<Self, Error> {
        FrameBuffer::zeroed(length, RECEIVE_PREFIX_LEN).map(Self)
    }

    fn copy_from(bytes: &[u8]) -> Result<Self, Error> {
        FrameBuffer::copy_from(bytes, RECEIVE_PREFIX_LEN).map(Self)
    }

    pub(crate) fn retain(mut input: FrameInput<'_>, room: usize) -> Result<Self, Error> {
        let capacity = room.saturating_add(RECEIVE_PREFIX_LEN);
        if let Some(buffer) = input.take_buffer(RECEIVE_PREFIX_LEN..=MAX_NATIVE_HEADROOM, capacity)
        {
            return Ok(Self(buffer));
        }
        Self::copy_within(input.bytes(), room)
    }

    pub(crate) fn fit(self, room: usize) -> Result<Self, Error> {
        if self.charge() <= room {
            return Ok(self);
        }
        Self::copy_within(self.bytes(), room)
    }

    fn copy_within(bytes: &[u8], room: usize) -> Result<Self, Error> {
        if bytes.len() > room {
            return Err(Error::Capacity);
        }
        let body = Self::copy_from(bytes)?;
        if body.charge() > room {
            return Err(Error::Capacity);
        }
        Ok(body)
    }

    /// The message slot covers one CORE prefix. Count all other backing bytes,
    /// including headroom, independently of the wire length used for flow control.
    pub(crate) fn charge(&self) -> usize {
        self.0.retained_bytes().saturating_sub(RECEIVE_PREFIX_LEN)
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

    pub(crate) fn wire_len(&self) -> usize {
        self.0.len()
    }
}
