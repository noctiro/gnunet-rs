//! Pending datagram storage and the original completion/deadline owner.

use super::*;
use crate::budget::Alarm;
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_wire::official::FrameParts;
use std::collections::VecDeque;

struct Datagram<'id> {
    id: SendId<'id>,
    peer: Peer<'id>,
    bytes: Vec<u8>,
    hard: Instant,
    cancelled: bool,
}

pub(super) struct SendQueue<'id> {
    queue: VecDeque<Datagram<'id>>,
    limit: usize,
    bytes: usize,
    byte_limit: usize,
    alarm: Alarm,
}

impl<'id> SendQueue<'id> {
    pub(super) fn new(limit: usize, byte_limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Datagram<'id>>(limit)?;
        Ok(Self {
            queue: VecDeque::new(),
            limit,
            bytes: 0,
            byte_limit,
            alarm: Alarm::default(),
        })
    }

    fn has_room(&self, length: usize) -> bool {
        self.queue.len() < self.limit && length <= self.byte_limit - self.bytes
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.queue.capacity()
    }

    fn admit(
        &mut self,
        peer: Peer<'id>,
        identity: [u8; DATAGRAM_PREFIX_LEN],
        frame: FrameParts<'_>,
        hard: Instant,
    ) -> Result<SendId<'id>, Error> {
        let length = DATAGRAM_PREFIX_LEN + frame.encoded_len();
        if !self.has_room(length) {
            return Err(Fault::WouldBlock.into());
        }
        let mut bytes = vector(length)?;
        let charge = self
            .bytes
            .checked_add(bytes.capacity())
            .ok_or(Fault::Overflow)?;
        if charge > self.byte_limit {
            return Err(Fault::WouldBlock.into());
        }
        try_reserve_bounded_deque(&mut self.queue, self.limit, 1)?;
        bytes.extend_from_slice(&identity);
        let [prefix, payload] = frame.slices();
        bytes.extend_from_slice(prefix);
        bytes.extend_from_slice(payload);
        let id = SendId {
            instance: peer.instance,
            serial: peer.instance.next()?,
        };
        self.queue.push_back(Datagram {
            id,
            peer,
            bytes,
            hard,
            cancelled: false,
        });
        self.bytes = charge;
        Ok(id)
    }

    fn finished(
        &mut self,
        index: usize,
        outcome: Outcome,
        written: usize,
    ) -> Result<Event<'id>, Error> {
        let send = self.queue.remove(index).ok_or(Fault::Stale)?;
        self.bytes -= send.bytes.capacity();
        if self.queue.is_empty() {
            self.alarm = Alarm::default();
            reclaim_sparse_deque(&mut self.queue);
        }
        Ok(Event::Finished {
            send: send.id,
            peer: send.peer,
            outcome,
            written,
            frame_bytes: send.bytes.len() - DATAGRAM_PREFIX_LEN,
        })
    }
}

impl<'id> Client<'id> {
    /// Observe original peer and bounded queue/byte credit without allocation,
    /// new IO, a clock sample or admission. The caller still guards its original
    /// deadline; send independently rechecks that fixed target before native IO.
    pub fn request_available(&self, peer: Peer<'id>, frame_bytes: usize) -> Result<bool, Error> {
        let index = self.targets.find_generation(peer)?;
        if self.targets.get(index).retirement().is_some() {
            return Ok(false);
        }
        self.live()?;
        if frame_bytes < HEADER_LEN {
            return Err(Fault::InvalidInput.into());
        }
        if frame_bytes > peer.frame_limit() {
            return Err(Fault::TooLarge.into());
        }
        Ok(self.sends.has_room(DATAGRAM_PREFIX_LEN + frame_bytes))
    }
    /// Copy one complete official DHT frame once into its original bounded
    /// datagram. Its fixed native deadline is never renewed or retransmitted.
    pub fn send(
        &mut self,
        peer: Peer<'id>,
        frame: &[u8],
        hard: Instant,
    ) -> Result<SendId<'id>, Error> {
        self.send_parts(peer, FrameParts::new(frame, &[])?, hard)
    }

    pub(crate) fn send_parts(
        &mut self,
        peer: Peer<'id>,
        frame: FrameParts<'_>,
        hard: Instant,
    ) -> Result<SendId<'id>, Error> {
        self.live()?;
        let index = self.targets.find_generation(peer)?;
        if self.targets.get(index).retirement().is_some() {
            return Err(Fault::Closed.into());
        }
        if Instant::now() >= hard {
            return Err(Fault::Deadline.into());
        }
        if frame.encoded_len() > peer.frame_limit() {
            return Err(Fault::TooLarge.into());
        }
        let identity = self.identity.ok_or(Fault::NotReady)?;
        let id = self.sends.admit(peer, identity, frame, hard)?;
        self.wake();
        Ok(id)
    }
    /// Stop this exact queued original datagram without sending or replaying it.
    pub fn cancel(&mut self, id: SendId<'id>) -> Result<(), Error> {
        let send = self
            .sends
            .queue
            .iter_mut()
            .find(|send| send.id == id)
            .ok_or(Fault::StaleGeneration)?;
        send.cancelled = true;
        self.wake();
        Ok(())
    }

    pub(super) fn guard_sends(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<Event<'id>>, Error> {
        if self.sends.queue.is_empty() {
            return Ok(None);
        }
        let now = Instant::now();
        let mut first_deadline = None;
        let has_retirement = self.targets.has_retirement();
        for (index, send) in self.sends.queue.iter().enumerate() {
            // Targets remain in the table until this guard returns their queued
            // sends. Only a turn with retirement debt needs endpoint lookups.
            let retirement = if has_retirement {
                let target = self
                    .targets
                    .find_generation(send.peer)
                    .map_err(|_| Fault::Stale)?;
                self.targets.get(target).retirement()
            } else {
                None
            };
            let outcome = if let Some(reason) = retirement {
                Some(Outcome::Disconnected(reason))
            } else if send.cancelled {
                Some(Outcome::Cancelled)
            } else if now >= send.hard {
                Some(Outcome::Deadline)
            } else {
                None
            };
            if let Some(outcome) = outcome {
                return self.sends.finished(index, outcome, 0).map(Some);
            }
            if first_deadline.is_none_or(|(at, _)| send.hard < at) {
                first_deadline = Some((send.hard, index));
            }
        }
        if let Some((at, index)) = first_deadline
            && self.sends.alarm.poll(cx, Some(at)).is_some()
        {
            return self.sends.finished(index, Outcome::Deadline, 0).map(Some);
        }
        Ok(None)
    }

    pub(super) fn write_send(&mut self, cx: &mut Context<'_>) -> Result<Option<Event<'id>>, Error> {
        let mut blocked_family = None;
        for (index, send) in self.sends.queue.iter().enumerate() {
            let endpoint = send.peer.endpoint();
            let is_ipv6 = endpoint.is_ipv6();
            if blocked_family == Some(is_ipv6) {
                continue;
            }
            if Instant::now() >= send.hard {
                return self.sends.finished(index, Outcome::Deadline, 0).map(Some);
            }
            let socket = self
                .sockets
                .iter()
                .find(|socket| socket.local.address().is_ipv6() == is_ipv6)
                .ok_or(Fault::Closed)?;
            let (outcome, written) = match socket.socket.poll_send_to(cx, &send.bytes, endpoint) {
                Poll::Pending => {
                    // The socket owns family readiness. A later datagram on the
                    // same socket cannot make progress before its next wake.
                    if blocked_family.replace(is_ipv6).is_some() {
                        break;
                    }
                    continue;
                }
                Poll::Ready(Ok(written)) if written == send.bytes.len() => {
                    (Outcome::Written, written)
                }
                Poll::Ready(Ok(written)) => (
                    Outcome::Failed(Arc::new(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short UDP datagram write",
                    ))),
                    written,
                ),
                Poll::Ready(Err(error)) => (Outcome::Failed(Arc::new(error)), 0),
            };
            return self.sends.finished(index, outcome, written).map(Some);
        }
        Ok(None)
    }

    /// Check original cancellation, retirement and fixed send deadlines without
    /// new IO or a logical-clock sample. A host may call this before canonical
    /// clock stabilization so existing native bounds cannot be postponed.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Result<Option<Event<'id>>, Error> {
        if self.closed {
            return Ok(None);
        }
        self.receive_pool.register(cx.waker());
        self.guard_sends(cx)
    }
}
