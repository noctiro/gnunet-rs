//! Best-effort communicator delivery without CORE flow credit.

use super::{Engine, NetworkStep, Output, Role};
use crate::{
    PeerId, communicator,
    outbound::{Payload, Traffic},
    p2p::Backchannel,
};
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, MAX_MESSAGE_SIZE, communicator::BackchannelIncoming};

impl Engine {
    pub(super) fn queue_backchannel(
        &mut self,
        peer: PeerId,
        body: Backchannel<'_>,
    ) -> Result<(), Error> {
        let envelope = body.prepare()?;
        let size = envelope.encoded_len();
        let Some(slot) = self
            .peers
            .position(peer)
            .filter(|&p| self.control_route_fits(&self.peers[p], size))
        else {
            self.backchannel_drop(Error::NotReady);
            return Ok(());
        };
        if !self.control_room(size) {
            self.backchannel_drop(Error::Capacity);
            return Ok(());
        }
        let job = self.prepare_job_with(slot, size, None, Traffic::Control, |_| {
            let mut payload = Payload::zeroed(size)?;
            envelope.encode(payload.as_mut_slice())?;
            Ok(payload)
        })?;
        self.commit_job(job);
        Ok(())
    }

    pub(super) fn receive_backchannel(
        &mut self,
        peer: PeerId,
        input: &mut FrameInput<'_>,
    ) -> Result<NetworkStep, Error> {
        let envelope = Backchannel::decode(input.bytes())?;
        let Some(client) = self.clients.iter().find(|c| {
            c.role == Role::Communicator && c.prefix.as_deref() == Some(envelope.communicator)
        }) else {
            self.backchannel_drop(Error::NotFound);
            return Ok(NetworkStep::Processed(false));
        };
        if !self.output_room(1) {
            self.backchannel_drop(Error::Capacity);
            return Ok(NetworkStep::Processed(false));
        }
        let client = client.id.clone();
        let range = envelope.message_range();
        let frame = BackchannelIncoming::encode_prefix(peer.0, range.len()).and_then(|prefix| {
            // Each output slot retains at most one wire-sized allocation.
            // Allow the fixed ingress envelope as overhead; compact larger
            // backing such as a short message with a long target-name suffix.
            let bound = (prefix.len() + range.len() + communicator::INCOMING_PREFIX_LEN)
                .min(MAX_MESSAGE_SIZE);
            input.try_retain_range_with_prefix(range, &prefix, bound)
        });
        match frame {
            Ok(bytes) => {
                self.output.push_back(Output::Frame {
                    client,
                    bytes: bytes.into(),
                });
                Ok(NetworkStep::Processed(false))
            }
            Err(error) => Ok(NetworkStep::LocalFailure(error)),
        }
    }

    fn backchannel_drop(&mut self, reason: Error) {
        self.backchannel_dropped = self.backchannel_dropped.saturating_add(1);
        self.last_backchannel_drop = Some(reason);
    }
}
