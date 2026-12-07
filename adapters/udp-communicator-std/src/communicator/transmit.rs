//! Atomic native sends, original result ownership and endpoint retirement.
use super::*;

impl Communicator<'_> {
    pub(super) fn completion_endpoint(&self, completion: &Completion) -> Result<&Endpoint, Error> {
        self.endpoints
            .get(completion.endpoint)
            .filter(|endpoint| endpoint.generation() == completion.generation)
            .ok_or(Error::Stale)
    }

    fn pending_for(&self, index: Slot, endpoint: &Endpoint) -> Result<Option<Slot>, Error> {
        let Some(slot) = self
            .sockets
            .get(endpoint.socket())
            .and_then(DatagramSocket::pending_completion)
        else {
            return Ok(None);
        };
        let completion = self.completions.get(slot).ok_or(Error::Stale)?;
        if completion.endpoint != index {
            return Ok(None);
        }
        if completion.generation != endpoint.generation() {
            return Err(Error::Stale);
        }
        Ok(Some(slot))
    }

    fn remove_completion(&mut self, slot: Slot) -> Result<Completion, Error> {
        let completion = self
            .completions
            .remove_retaining_initial_capacity(slot)
            .ok_or(Error::Stale)?;
        self.completions.reclaim_sparse_capacity();
        Ok(completion)
    }

    pub(super) fn cancel_completion(&mut self, slot: Slot) -> Result<Completion, Error> {
        let completion = self.completions.get(slot).ok_or(Error::Stale)?;
        let endpoint = self.completion_endpoint(completion)?;
        let target = endpoint.target();
        let index = endpoint.socket();
        let socket = self.sockets.get_mut(index).ok_or(Error::Stale)?;
        if socket.pending_completion() != Some(slot)
            || socket.pending().is_none_or(|(actual, packet)| {
                actual != target || packet.operation() != completion.operation
            })
        {
            return Err(Error::Stale);
        }
        drop(socket.cancel_send());
        self.remove_completion(slot)
    }

    pub(super) fn fail_endpoint_send(
        &mut self,
        index: Slot,
        failure: OwnedFrame,
    ) -> Result<(), Error> {
        // A negative SEND result makes TRANSPORT discard the QID. Both KX
        // and BOX share this sender generation, so neither may keep granting
        // credit or make a later CREATE appear to have a live queue. Preserve
        // the original failure first, then let bounded maintenance drain the
        // existing generation's completion and DOWNs without replaying it.
        if self.endpoints.get(index).is_none() {
            return Err(Error::Stale);
        }
        self.push(failure, Origin::Effect)?;
        self.endpoints.mark_retiring(index)?;
        Ok(())
    }

    pub(super) fn transmit(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
    ) -> Poll<Result<Activity, Failure>> {
        self.transmit_with(cx, now, DatagramSocket::poll_send)
    }

    pub(super) fn transmit_with(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        mut poll_send: impl FnMut(
            &mut DatagramSocket,
            &mut Context<'_>,
        ) -> Poll<Result<crate::socket::Sent, SocketError>>,
    ) -> Poll<Result<Activity, Failure>> {
        let mut round = self.completions.round_from(self.tx_cursor);
        while let Some(slot) = round.next(&self.completions) {
            let completion = self.completions.get(slot).ok_or(Error::Stale)?;
            let index = completion.endpoint;
            let endpoint = self.completion_endpoint(completion)?;
            let socket = endpoint.socket();
            let target = endpoint.target();
            let live = self.endpoints.live_at(endpoint, now);
            let native = self.sockets.get_mut(socket).ok_or(Error::Stale)?;
            if native.pending_completion() != Some(slot) {
                return Poll::Ready(Err(Error::Stale.into()));
            }
            // A retained send can outlive its preparation while the socket is
            // backpressured. Check the same live endpoint's actual ACK target
            // before every native retry, even when transmission wins the fair
            // turn before maintenance. Retirement preserves the original failure.
            if !live {
                if let Some(activity) = self.retire_endpoint(index, None)? {
                    self.tx_cursor = slot.after();
                    return Poll::Ready(Ok(activity));
                }
                continue;
            }
            let result = match poll_send(native, cx) {
                Poll::Pending => continue,
                Poll::Ready(result) => result,
            };
            self.tx_cursor = slot.after();
            let completion = if result.is_ok() {
                self.remove_completion(slot)?
            } else {
                self.cancel_completion(slot)?
            };
            let peer = completion.callback.peer;
            match result {
                Ok(sent) => {
                    if sent.operation != completion.operation || sent.target != target {
                        self.fail_endpoint_send(index, completion.callback.finish(false)?)?;
                        return Poll::Ready(Err(Error::Stale.into()));
                    }
                    self.push(completion.callback.finish(true)?, Origin::Effect)?;
                    return Poll::Ready(Ok(Activity::NativeSent {
                        peer,
                        target,
                        mode: completion.mode,
                        bytes: sent.bytes,
                    }));
                }
                Err(error) => {
                    self.fail_endpoint_send(index, completion.callback.finish(false)?)?;
                    return match error {
                        SocketError::Io(error)
                            if gnunet_native::network::isolated_datagram_send_error(&error) =>
                        {
                            Poll::Ready(Ok(Activity::SendError {
                                socket,
                                peer,
                                target,
                                error,
                            }))
                        }
                        error => Poll::Ready(Err(error.into())),
                    };
                }
            }
        }
        Poll::Pending
    }
    pub(super) fn retire_endpoint(
        &mut self,
        index: Slot,
        room: Option<Budget>,
    ) -> Result<Option<Activity>, Failure> {
        let Some(endpoint) = self.endpoints.get(index) else {
            return Ok(None);
        };
        let queues = endpoint.queues();
        if queues.source != self.publication_source.generation {
            self.remove_endpoint(index)?;
            return Ok(Some(Activity::Retired));
        }
        // Retirement is terminal for this generation, including while failure
        // and queue-down effects are backpressured. No later ACK or command may
        // revive the sender between those bounded steps.
        let held = self.pending_for(index, endpoint)?;
        if let Some(slot) = held {
            self.endpoints.mark_retiring(index)?;
            // Release this completion's reserved slots with its original failure
            // first. Requiring both queue-down frames in the same step can exceed
            // the valid four-frame budget while another socket also owns a TX.
            if !self.room_without(1, transport::SEND_RESULT_BYTES, Some(slot)) {
                return Ok(None);
            }
            let completion = self.cancel_completion(slot)?;
            self.push(completion.callback.finish(false)?, Origin::Effect)?;
            return Ok(Some(Activity::Command));
        }
        let room = room.unwrap_or_else(|| self.effect_room(None).unwrap_or_default());
        if !queues.downs().fits(room) {
            self.endpoints.block_withdrawal(index)?;
            return Ok(None);
        }
        self.endpoints.mark_retiring(index)?;
        let endpoint = self.endpoints.get(index).ok_or(Error::Stale)?;
        let queue = endpoint.queue(queues.kx, 0, false)?;
        let kx = frozen(transport::QUEUE_DOWN_BYTES, |out| queue.down(out))?;
        let boxed = if let Some(id) = queues.boxed {
            let queue = endpoint.queue(id, 0, true)?;
            Some(frozen(transport::QUEUE_DOWN_BYTES, |out| queue.down(out))?)
        } else {
            None
        };
        self.remove_endpoint(index)?;
        self.push(kx, Origin::Effect)?;
        if let Some(frame) = boxed {
            self.push(frame, Origin::Effect)?;
        }
        if self.restoring {
            // A queue withdrawn during recovery remains part of that actual
            // publication prefix until its final DOWN is wholly written.
            self.restore_fence = self.next_effect;
        }
        Ok(Some(Activity::Retired))
    }

    pub(super) fn remove_endpoint(&mut self, index: Slot) -> Result<(), Error> {
        let endpoint = self.endpoints.get(index).ok_or(Error::Stale)?;
        if self.pending_for(index, endpoint)?.is_some() {
            return Err(Error::Stale);
        }
        let mut removed = self.endpoints.remove(index).ok_or(Error::Stale)?;
        removed.endpoint.sender.close();
        if removed.last_for_peer {
            self.peers
                .routes_gone(removed.endpoint.sender.peer(), self.last_clock);
        }
        let socket = removed.endpoint.socket();
        if !self.closing
            && socket >= self.sockets.defaults().len()
            && !self.endpoints.uses_socket(socket)
        {
            self.sockets.remove_scan(socket);
        }
        Ok(())
    }
}
