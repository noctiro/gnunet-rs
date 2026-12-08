//! Packet storage shared by direct and virtual transmission.
use crate::{PeerId, communicator::SEND_PREFIX_LEN};
use core::{
    mem,
    ops::{Deref, Range},
};
use gnunet_client::transport::SEND_PREFIX_LEN as CORE_SEND_PREFIX_LEN;
use gnunet_types::Error;
use gnunet_wire::official::{
    FrameBuffer, FrameInput, MessageHeader, OwnedFrame, message_type::TRANSPORT_SEND_MSG,
};

/// Extra space before a CORE SEND frame for an in-place communicator SEND prefix.
pub const CORE_SEND_HEADROOM: usize = SEND_PREFIX_LEN - CORE_SEND_PREFIX_LEN;

pub(crate) struct SendPrefix([u8; SEND_PREFIX_LEN]);

impl SendPrefix {
    const MESSAGE_ID: Range<usize> = 8..16;

    pub(crate) fn new(
        queue: u32,
        mid: [u8; 8],
        peer: PeerId,
        payload_len: usize,
    ) -> Result<Self, Error> {
        let total = SEND_PREFIX_LEN
            .checked_add(payload_len)
            .ok_or(Error::Overflow)?;
        let mut prefix = [0; SEND_PREFIX_LEN];
        MessageHeader::from_total_size(TRANSPORT_SEND_MSG, total)?.encode(&mut prefix)?;
        prefix[4..8].copy_from_slice(&queue.to_be_bytes());
        prefix[Self::MESSAGE_ID].copy_from_slice(&mid);
        prefix[16..].copy_from_slice(&peer.0);
        Ok(Self(prefix))
    }

    pub(crate) fn frame(self, input: &[u8]) -> Result<OwnedFrame, Error> {
        OwnedFrame::copy_from_parts(&self.0, input)
    }

    pub(crate) fn message_id(frame: &OwnedFrame) -> Result<[u8; 8], Error> {
        crate::p2p::bytes(frame, Self::MESSAGE_ID.start)
    }
}

/// Original network message, with space for an IPC prefix before its body.
pub(crate) struct Payload(FrameBuffer);

impl Payload {
    pub(crate) fn retain(mut input: FrameInput<'_>, room: usize) -> Result<Self, Error> {
        let limit = room.saturating_add(SEND_PREFIX_LEN);
        if let Some(frame) = input.take_buffer_with_prefix(SEND_PREFIX_LEN, limit) {
            return Ok(Self(frame));
        }
        let frame = FrameBuffer::copy_from_parts(&[0; SEND_PREFIX_LEN], input.bytes())?;
        if frame.retained_bytes() > limit {
            return Err(Error::Capacity);
        }
        Ok(Self(frame))
    }

    pub(crate) fn zeroed(length: usize) -> Result<Self, Error> {
        let total = SEND_PREFIX_LEN.checked_add(length).ok_or(Error::Overflow)?;
        FrameBuffer::zeroed(total, 0).map(Self)
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0[SEND_PREFIX_LEN..]
    }

    // One fixed IPC prefix per job is accounted for by the job count. Any
    // other retained capacity must fit the network byte budget.
    pub(crate) fn charge(&self) -> usize {
        self.0.retained_bytes().saturating_sub(SEND_PREFIX_LEN)
    }

    pub(crate) fn virtual_handoff_cost(&self) -> usize {
        // The virtual queue charges the full allocation; the job already paid
        // for everything except its fixed IPC prefix.
        self.0.retained_bytes() - self.charge()
    }

    fn take_packet(&mut self, prefix: SendPrefix) -> FrameBuffer {
        self.0[..SEND_PREFIX_LEN].copy_from_slice(&prefix.0);
        mem::take(&mut self.0)
    }

    fn take_virtual(&mut self) -> FrameBuffer {
        let len = self.len();
        self.0.retain_suffix(len);
        mem::take(&mut self.0)
    }
}

impl Deref for Payload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.0.get(SEND_PREFIX_LEN..).unwrap_or_default()
    }
}

pub(crate) enum Packet {
    /// A whole handoff ends the job and takes its original allocation.
    DirectOriginal(SendPrefix),
    VirtualOriginal,
    /// Encoded fragments, reliability wrappers or bare virtual network bytes.
    Encoded(FrameBuffer),
}

impl Packet {
    pub(crate) fn encode(
        prefix: Option<SendPrefix>,
        length: usize,
        headroom: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let offset = prefix.as_ref().map_or(0, |_| SEND_PREFIX_LEN);
        let total = length.checked_add(offset).ok_or(Error::Overflow)?;
        let mut bytes = FrameBuffer::zeroed(total, headroom)?;
        if let Some(prefix) = prefix {
            bytes[..offset].copy_from_slice(&prefix.0);
        }
        write(&mut bytes[offset..])?;
        Ok(Self::Encoded(bytes))
    }

    pub(crate) fn finish(self, payload: &mut Payload) -> FrameBuffer {
        match self {
            Self::DirectOriginal(prefix) => payload.take_packet(prefix),
            Self::VirtualOriginal => payload.take_virtual(),
            Self::Encoded(bytes) => bytes,
        }
    }
}
