//! A SEND command borrows its physical MQ cursor until admission or rejection.
use super::{Failure, Ipc, Role};
use bytes::Bytes;
use gnunet_service_runtime::framing::{ReceiveLayout, ReceiveStorage};
use gnunet_transport_quic::Profile;
use gnunet_types::Error as Protocol;
use gnunet_wire::official::{
    FrameInput, MessageHeader, OwnedFrame,
    communicator::{Request, Response, SEND_PREFIX},
    message_type::TRANSPORT_SEND_MSG,
};
use tokio::time::Instant;

pub(super) fn receive_storage(profile: Profile) -> ReceiveStorage {
    const fn layout(profile: Profile) -> ReceiveLayout {
        ReceiveLayout::bounded(
            TRANSPORT_SEND_MSG,
            0,
            SEND_PREFIX + profile.advertised_mtu(),
        )
    }
    const RAW: &[ReceiveLayout] = &[layout(Profile::Raw)];
    const HTTP3: &[ReceiveLayout] = &[layout(Profile::Http3)];
    ReceiveStorage::TransferSelected(match profile {
        Profile::Raw => RAW,
        Profile::Http3 => HTTP3,
    })
}

/// One immutable, already validated GNUnet frame.
pub(crate) struct SendBody(OwnedFrame);

impl SendBody {
    fn retain(mut input: FrameInput<'_>) -> Result<Self, Protocol> {
        let wire_len = input.bytes().len();
        input.skip_prefix(SEND_PREFIX)?;
        input.try_retain(wire_len).map(Self)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    fn provider_capacity_limit(&self) -> usize {
        // The provider limits visible stream bytes; a pending slice can pin the
        // whole owner. Allow at most one original body length of extra backing.
        self.len().saturating_mul(2)
    }

    /// Share bounded backing; the last provider slice drops its wiping owner.
    /// A prefix-heavy frame stays with the caller for borrowed writes or copying.
    pub(crate) fn try_share_with_provider(self) -> Result<Bytes, Self> {
        if self.0.retained_bytes() <= self.provider_capacity_limit() {
            Ok(Bytes::from_owner(self.0))
        } else {
            Err(self)
        }
    }

    /// Supply owned DATA to providers that cannot write a borrowed body.
    #[cfg(feature = "h3-profile")]
    pub(crate) fn into_provider_bytes(self) -> Result<Bytes, Protocol> {
        match self.try_share_with_provider() {
            Ok(bytes) => Ok(bytes),
            Err(frame) => FrameInput::from(frame.as_ref())
                .try_retain(frame.provider_capacity_limit())
                .map(Bytes::from_owner),
        }
    }

    #[cfg(test)]
    pub(crate) fn copy_from(bytes: &[u8]) -> Result<Self, Protocol> {
        Self::with_headroom(bytes, 0)
    }

    #[cfg(test)]
    pub(crate) fn with_headroom(bytes: &[u8], headroom: usize) -> Result<Self, Protocol> {
        gnunet_wire::official::Frame::decode(bytes)?;
        Ok(Self(
            gnunet_wire::official::FrameBuffer::copy_from(bytes, headroom)?.freeze(),
        ))
    }
}

impl AsRef<[u8]> for SendBody {
    fn as_ref(&self) -> &[u8] {
        self.0.bytes()
    }
}

pub(crate) struct SendCommand<'a> {
    ipc: &'a mut Ipc,
    queue: u32,
    mid: [u8; 8],
    peer: [u8; 32],
    length: usize,
    hard: Instant,
}

impl Ipc {
    pub(crate) fn send_command(&mut self) -> Result<Option<SendCommand<'_>>, Failure> {
        let Some(wire) = self.channel.framing().and_then(|framing| framing.frame()) else {
            return Ok(None);
        };
        if MessageHeader::decode(wire)?.message_type() != TRANSPORT_SEND_MSG {
            return Ok(None);
        }
        let Response::Send(queue, mid, peer, body) = Response::decode(wire)? else {
            return Err(Protocol::Conflict.into());
        };
        let length = body.len();
        let hard = self.input_hard().ok_or(Protocol::Conflict)?;
        Ok(Some(SendCommand {
            ipc: self,
            queue,
            mid,
            peer,
            length,
            hard,
        }))
    }
}

impl SendCommand<'_> {
    pub(crate) fn destination(&self) -> (u32, [u8; 32]) {
        (self.queue, self.peer)
    }

    pub(crate) fn correlation(&self) -> (u32, [u8; 8]) {
        (self.queue, self.mid)
    }

    /// A refusal due to output pressure leaves the original command ready.
    pub(crate) fn reject(self) -> Result<bool, Failure> {
        let result = Request::Sent {
            queue: self.queue,
            message_id: self.mid,
            peer: self.peer,
            status: 0,
        };
        if !self.ipc.room_request(result)? {
            return Ok(false);
        }
        self.ipc.enqueue(result, Role::Control, self.hard)?;
        self.ipc.release()?;
        Ok(true)
    }

    /// Admit the command within its original deadline and the queue's MTU.
    /// Failure leaves the input in place. No native SEND has been submitted.
    pub(crate) fn retain(
        self,
        mtu: u32,
        source_hard: Instant,
    ) -> Result<(SendBody, Instant), Failure> {
        let hard = self.hard.min(source_hard);
        if Instant::now() >= hard {
            return Err(Protocol::Deadline.into());
        }
        if self.length > mtu as usize {
            return Err(Protocol::TooLarge.into());
        }
        let framing = self.ipc.channel.framing_mut().ok_or(Protocol::NotReady)?;
        let body = framing
            .with_frame_input(SendBody::retain)
            .ok_or(Protocol::NotReady)??;
        // A transfer already advanced the physical cursor; a copy did not.
        framing.release_frame();
        self.ipc.input = None;
        Ok((body, hard))
    }
}

#[cfg(all(test, feature = "h3-profile"))]
#[test]
fn provider_keeps_large_send_backing_and_compacts_prefix_heavy_frames() -> Result<(), Protocol> {
    use gnunet_transport_quic::h3::ADVERTISED_MTU;

    let mut body = [0; ADVERTISED_MTU];
    for (size, shares) in [(4, false), (ADVERTISED_MTU, true)] {
        body[..2].copy_from_slice(&(size as u16).to_be_bytes());
        let body = &body[..size];
        let frame = SendBody::with_headroom(body, SEND_PREFIX)?;
        let original = frame.as_ref().as_ptr();
        let mut bytes = frame.into_provider_bytes()?;
        assert_eq!(bytes, body);
        assert_eq!(bytes.as_ptr() == original, shares);
        let suffix = bytes.split_off(size - 1);
        drop(bytes);
        assert_eq!(suffix, body[size - 1..]);
    }
    Ok(())
}
