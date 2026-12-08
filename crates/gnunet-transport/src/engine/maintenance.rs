//! Bounded physical communicator progress while domain output remains blocked.
use super::*;

impl Engine {
    /// Process only an already registered physical communicator's maintenance
    /// input, without pumping transmission Jobs. `None` leaves the complete
    /// original frame and every Engine owner unchanged; native callers retain
    /// it under its existing first-byte/source bound. CORE/app/monitor business
    /// and new communicator registration stay behind the domain barrier.
    pub fn receive_maintenance_at(
        &mut self,
        owner: &ClientId,
        bytes: &[u8],
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<Option<ReceiveOutcome>, Error> {
        self.receive_maintenance_from_at(owner, bytes.into(), times, signer, entropy)
    }

    /// Offer owned receive storage on the same bounded maintenance path.
    /// A deferred original keeps its bytes and source on the native stream.
    ///
    /// # Errors
    ///
    /// Returns time, role, framing or resource errors from maintenance dispatch.
    pub fn receive_maintenance_from_at(
        &mut self,
        owner: &ClientId,
        frame: FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<Option<ReceiveOutcome>, Error> {
        self.validate_times(times)?;
        let client = self.client(owner)?;
        if self.clients[client].role != Role::Communicator {
            return Ok(None);
        }
        let bytes = frame.bytes();
        let kind = Frame::decode(bytes)?.header().message_type();
        if !matches!(
            kind,
            mt::TRANSPORT_ADD_ADDRESS
                | mt::TRANSPORT_DEL_ADDRESS
                | mt::TRANSPORT_INCOMING_MSG
                | mt::TRANSPORT_QUEUE_SETUP
                | mt::TRANSPORT_QUEUE_TEARDOWN
                | mt::TRANSPORT_QUEUE_CREATE_OK
                | mt::TRANSPORT_QUEUE_CREATE_FAIL
                | mt::TRANSPORT_SEND_MSG_ACK
                | mt::TRANSPORT_QUEUE_UPDATE
                | mt::TRANSPORT_BURST_FINISHED
        ) {
            return Ok(None);
        }
        let request = communicator::Request::decode(bytes)?;
        if let communicator::Request::Incoming { message, .. } = request
            && self.dv_source_active()
            && p2p::DvFrame::classify(message).is_some()
        {
            // Raw DV requires the original explicit source and both captured
            // targets. Never downgrade it to the legacy scheduling-only path.
            return Ok(None);
        }
        if !self.maintenance_fits(owner, request, times)? {
            return Ok(None);
        }
        self.receive_inner(
            owner,
            frame,
            times,
            signer,
            entropy,
            ReceiveMode::Maintenance(None),
        )
        .map(Some)
    }

    /// Same maintenance path for an actual envelope that can reach DV. Its original
    /// Source, mono/canonical targets and physical FC debt survive all staging.
    pub fn receive_dv_maintenance_at(
        &mut self,
        input: dv_bridge::NativeInput<'_>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<Option<ReceiveOutcome>, Error> {
        self.validate_times(times)?;
        let client = self.client(input.owner)?;
        if self.clients[client].role != Role::Communicator {
            return Ok(None);
        }
        let request = self.check_native_input(&input, times)?;
        if !self.maintenance_fits(input.owner, request, times)? {
            return Ok(None);
        }
        let original = input.origin();
        self.receive_inner(
            input.owner,
            input.frame,
            times,
            signer,
            entropy,
            ReceiveMode::Maintenance(Some(original)),
        )
        .map(Some)
    }

    fn maintenance_fits(
        &self,
        owner: &ClientId,
        request: communicator::Request<'_>,
        times: Times,
    ) -> Result<bool, Error> {
        Ok(match request {
            communicator::Request::Register { .. } | communicator::Request::Backchannel { .. } => {
                return Ok(false);
            }
            communicator::Request::QueueSetup { queue, .. } => {
                if self.routes.len() == self.limits.queues
                    || self
                        .routes
                        .queue_index(owner, queue.peer, queue.id)
                        .is_some()
                    || (self.peers.position(queue.peer).is_none()
                        && self.peers.len() == self.limits.peers)
                    || (queue.mtu >= Challenge::WIRE_LEN as u32
                        && queue.length > 0
                        && !self.control_room(Challenge::WIRE_LEN))
                {
                    return Ok(false);
                }
                true
            }
            communicator::Request::QueueDown { peer, id } => {
                self.queue_retirement_fits(owner, peer, id, times.monotonic().0)
            }
            communicator::Request::Sent {
                peer,
                queue,
                message_id,
                status,
            } if status != 1
                && self.callbacks.active(message_id).is_some_and(|a| {
                    a.key.matches_queue(&self.peers, owner, peer, queue) && !a.retired
                }) =>
            {
                self.queue_retirement_fits(owner, peer, queue, times.monotonic().0)
            }
            communicator::Request::Incoming {
                peer,
                flow_control,
                message,
                ..
            } => self.incoming_fits(peer, message, flow_control)?,
            _ => true,
        })
    }

    /// Upper bound for one decoded network envelope. Reassembly may expose a
    /// validation or CORE payload, so reserve both possibilities before its
    /// original assembly/FC ownership can change. No space means no mutation.
    fn incoming_fits(&self, peer: PeerId, bytes: &[u8], flow_control: bool) -> Result<bool, Error> {
        let credit = usize::from(flow_control);
        let Ok(frame) = Frame::decode(bytes) else {
            // A malformed remote body belongs to the original network drop
            // path; only its physical credit needs a slot.
            return Ok(self.output.room(credit));
        };
        let needed = match frame.header().message_type() {
            mt::TRANSPORT_ADDRESS_VALIDATION_RESPONSE if Validation::decode(bytes).is_ok() => {
                return Ok(self.output.room_within(1, self.limits.messages)
                    && self.peer_connect_fits(self.peers.position(peer), 1 + credit));
            }
            mt::TRANSPORT_FRAGMENT => {
                let cores = self.clients.iter().filter(|c| c.role == Role::Core).count();
                let needed = cores.checked_add(1 + credit).ok_or(Error::Overflow)?;
                return Ok(self.output.room_within(needed, self.limits.messages));
            }
            mt::TRANSPORT_ADDRESS_VALIDATION_CHALLENGE
            | mt::TRANSPORT_ADDRESS_VALIDATION_RESPONSE
            | mt::TRANSPORT_FLOW_CONTROL
            | mt::TRANSPORT_RELIABILITY_ACK
            | mt::TRANSPORT_DV_LEARN
            | mt::TRANSPORT_DV_BOX => 0,
            mt::TRANSPORT_BACKCHANNEL_ENCAPSULATION => 1,
            mt::TRANSPORT_RELIABILITY_BOX => {
                match p2p::Reliable::decode(bytes) {
                    Ok(boxed)
                        if Frame::decode(boxed.message).is_ok_and(|inner| {
                            !matches!(
                                inner.header().message_type(),
                                mt::TRANSPORT_FRAGMENT | mt::TRANSPORT_RELIABILITY_BOX
                            )
                        }) =>
                    {
                        return self.incoming_fits(peer, boxed.message, flow_control);
                    }
                    // The real network handler records the exact decode or
                    // nesting refusal and emits only the original FC response.
                    Ok(_) | Err(_) => 0,
                }
            }
            _ => self
                .clients
                .iter()
                .filter(|c| c.role == Role::Core && c.payload)
                .count(),
        };
        Ok(self
            .output
            .room(needed.checked_add(credit).ok_or(Error::Overflow)?))
    }

    /// Check publication against the paths that survive this exact queue.
    fn queue_retirement_fits(&self, owner: &ClientId, peer: PeerId, queue: u32, now: u64) -> bool {
        let Some(slot) = self.peers.position(peer) else {
            return true;
        };
        let paths = self.peer_paths_except(slot, now, Some((owner, queue)));
        self.peer_refresh_fits(slot, paths)
    }
}

#[cfg(test)]
mod tests;
