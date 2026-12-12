//! Exact TRANSPORT effect storage for one authenticated receive plan.
use super::{EffectBuffers, incoming_header, notify};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error;
use gnunet_udp_communicator_core::{PeerId, receive::ReceiveLayout, wire::Ack};
use gnunet_wire::official::FrameBuffer;
use zeroize::Zeroizing;

pub(crate) struct ReceiveFrames {
    peer: PeerId,
    acknowledgements: [FrameBuffer; 2],
    message: Zeroizing<Vec<u8>>,
}

impl EffectBuffers {
    pub(crate) fn reserve_receive(
        &mut self,
        peer: PeerId,
        layout: ReceiveLayout,
    ) -> Result<ReceiveFrames, Error> {
        let mut acknowledgements = [FrameBuffer::default(), FrameBuffer::default()];
        for output in acknowledgements.iter_mut().take(layout.acknowledgements()) {
            *output = self.notification()?;
        }
        let mut message = Zeroizing::new(Vec::new());
        if let Some(bytes) = layout.message_bytes() {
            let (header, size) = incoming_header(peer, bytes)?;
            message = self.incoming(size)?;
            message.extend_from_slice(&header);
        }
        Ok(ReceiveFrames {
            peer,
            acknowledgements,
            message,
        })
    }
}

impl ReceiveFrames {
    /// The receive core appends the proven message after the final frame header.
    pub(crate) fn message_output(&mut self) -> &mut Vec<u8> {
        &mut self.message
    }

    /// Publish locally generated ACKs in order, then the application frame.
    pub(crate) fn finish(
        self,
        acks: [Option<Ack>; 2],
    ) -> Result<impl Iterator<Item = OwnedFrame>, Error> {
        let mut frames = [None, None, None];
        for (index, (ack, mut buffer)) in acks
            .into_iter()
            .flatten()
            .zip(self.acknowledgements)
            .enumerate()
        {
            notify(self.peer, ack, &mut buffer)?;
            frames[index] = Some(buffer.freeze());
        }
        if !self.message.is_empty() {
            frames[2] = Some(OwnedFrame::from_zeroizing(self.message));
        }
        Ok(frames.into_iter().flatten())
    }
}
