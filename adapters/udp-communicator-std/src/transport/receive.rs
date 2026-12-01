//! Exact TRANSPORT effect storage for one authenticated receive plan.
use super::{ACK_NOTIFY_BYTES, incoming_header, notify};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error;
use gnunet_udp_communicator_core::{PeerId, receive::ReceiveLayout, wire::Ack};
use zeroize::Zeroizing;

pub(crate) struct ReceiveFrames {
    peer: PeerId,
    acknowledgements: [Zeroizing<Vec<u8>>; 2],
    message: Zeroizing<Vec<u8>>,
}

impl ReceiveFrames {
    pub(crate) fn reserve(peer: PeerId, layout: ReceiveLayout) -> Result<Self, Error> {
        let mut acknowledgements = [Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new())];
        for output in acknowledgements.iter_mut().take(layout.acknowledgements()) {
            output
                .try_reserve_exact(ACK_NOTIFY_BYTES)
                .map_err(|_| Error::Capacity)?;
            output.resize(ACK_NOTIFY_BYTES, 0);
        }
        let mut message = Zeroizing::new(Vec::new());
        if let Some(bytes) = layout.message_bytes() {
            let (header, size) = incoming_header(peer, bytes)?;
            message
                .try_reserve_exact(size)
                .map_err(|_| Error::Capacity)?;
            message.extend_from_slice(&header);
        }
        Ok(Self {
            peer,
            acknowledgements,
            message,
        })
    }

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
            frames[index] = Some(OwnedFrame::from_zeroizing(buffer));
        }
        if !self.message.is_empty() {
            frames[2] = Some(OwnedFrame::from_zeroizing(self.message));
        }
        Ok(frames.into_iter().flatten())
    }
}
