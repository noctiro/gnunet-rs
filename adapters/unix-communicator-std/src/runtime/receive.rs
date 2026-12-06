//! Admit one Unix datagram and retain its bytes until TRANSPORT can accept it.

use super::{
    Bound, Debt, Event, Fault, IncomingKey, OUTPUT_PROGRESS_BYTES, Protocol, Role, Runtime, Write,
};
use crate::native::Address;
use gnunet_service_runtime::framing::{Class, FrameParts, OwnedFrame, SendQueue};
use gnunet_unix_communicator::{Datagram, PREFIX};
use gnunet_wire::official::{
    FrameBuffer,
    communicator::{INCOMING_PREFIX, IncomingHeader},
};
use std::{
    mem,
    task::{Context, Poll, ready},
};
use zeroize::Zeroize;

// Place the inner message at its eventual IPC offset. The native socket still
// receives only the original datagram allowance, including any ignored tail.
const HEADROOM: usize = INCOMING_PREFIX - PREFIX;

struct Input {
    source: Address,
    peer: [u8; 32],
    bytes: usize,
    message_end: usize,
    bound: Bound,
}

pub(super) struct Receive {
    capacity: usize,
    window: Option<Window>,
}

struct Window {
    frame: FrameBuffer,
    pending: Option<Input>,
}

impl Window {
    fn new(capacity: usize) -> Result<Self, Protocol> {
        Ok(Self {
            frame: FrameBuffer::zeroed(capacity, HEADROOM)?,
            pending: None,
        })
    }

    fn take_frame(
        &mut self,
        prefix: &[u8; INCOMING_PREFIX],
        len: usize,
    ) -> Result<OwnedFrame, Protocol> {
        self.frame.try_set_extent(len, 0)?;
        self.frame[..INCOMING_PREFIX].copy_from_slice(prefix);
        Ok(mem::take(&mut self.frame).freeze())
    }

    fn restore_frame(&mut self, frame: OwnedFrame, capacity: usize) -> Result<(), Protocol> {
        // Only the inner message is used after native admission. Its bytes
        // have not moved; the replaced outer header and ignored tail are dead.
        self.frame = frame.into_buffer();
        self.frame.try_set_extent(capacity, HEADROOM)
    }

    fn retire(&mut self) -> Option<usize> {
        let input = self.pending.take()?;
        self.frame[..input.bytes].zeroize();
        Some(input.bytes)
    }
}

impl Receive {
    pub(super) fn new(capacity: usize) -> Result<Self, Fault> {
        Ok(Self {
            capacity,
            window: Some(Window::new(capacity)?),
        })
    }

    fn window(&mut self) -> Result<&mut Window, Fault> {
        match &mut self.window {
            Some(window) => Ok(window),
            window => Ok(window.insert(Window::new(self.capacity)?)),
        }
    }

    fn pending(&self) -> Option<&Input> {
        self.window.as_ref()?.pending.as_ref()
    }

    pub(super) fn bound(&self) -> Option<Bound> {
        self.pending().map(|input| input.bound)
    }

    pub(super) fn retire(&mut self) -> Option<usize> {
        self.window.as_mut()?.retire()
    }

    fn header(&self, flow_id: [u8; 8]) -> Result<([u8; INCOMING_PREFIX], usize), Fault> {
        let input = self.pending().ok_or(Protocol::NotReady)?;
        Ok(IncomingHeader {
            flow_control: true,
            flow_id,
            validity: u64::MAX,
            peer: input.peer,
            neighbour: [0; 32],
        }
        .encode(input.message_end - PREFIX)?)
    }

    fn enqueue<'id>(
        &mut self,
        mut queue: SendQueue<'_, Write<'id>>,
        id: Write<'id>,
        prefix: &[u8; INCOMING_PREFIX],
        len: usize,
    ) -> Result<(), Fault> {
        let window = self.window.as_mut().ok_or(Protocol::Stale)?;
        let input = window.pending.as_ref().ok_or(Protocol::NotReady)?;
        let backing = window.frame.retained_bytes();
        // Avoid pinning a large native read window behind a small message.
        let class = Class::Ordinary;
        if backing.saturating_sub(len) > len || !queue.can_retain_backing(len, backing, class) {
            let parts = FrameParts::new(prefix, &window.frame[PREFIX..input.message_end])?;
            queue.enqueue_copy_parts(parts, id, class)?;
            let _retired = window.retire();
        } else {
            queue.reserve(len, class)?;
            let frame = window.take_frame(prefix, len)?;
            if let Err(rejected) = queue.enqueue_owned(frame, id, class) {
                window.restore_frame(rejected.value.0, self.capacity)?;
                return Err(rejected.reason.into());
            }
            self.window = None;
        }
        Ok(())
    }
}

impl<'id> Runtime<'id> {
    pub(super) fn poll_network(
        &mut self,
        cx: &mut Context<'_>,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<(), Fault>> {
        // Reading again before retirement would overwrite the sole pending input.
        if !self.ready() || self.receive.pending().is_some() || self.debts.is_full() {
            return Poll::Pending;
        }
        let received = ready!(
            self.socket
                .as_mut()
                .ok_or(Protocol::Closed)?
                .poll_receive(cx, &mut self.receive.window()?.frame)
        )?;
        let Some(source) = received
            .source
            .filter(|_| !received.truncated && !received.ancillary_truncated)
        else {
            if let Some(error) = received.source_error {
                observe(Event::RejectedSource(error));
            }
            self.reject_datagram(received.bytes, Protocol::Malformed, observe);
            return Poll::Ready(Ok(()));
        };
        let window = self.receive.window()?;
        let packet = window
            .frame
            .get(..received.bytes)
            .ok_or(Protocol::Overflow)?;
        let data = match Datagram::decode(packet, self.mtu) {
            Ok(data) => data,
            Err(reason) => {
                self.reject_datagram(received.bytes, reason, observe);
                return Poll::Ready(Ok(()));
            }
        };
        let bound = Bound::new(now, self.limits.operation, self.parent)?;
        window.pending = Some(Input {
            source,
            peer: data.claimed_sender,
            bytes: received.bytes,
            message_end: PREFIX + data.message.len(),
            bound,
        });
        Poll::Ready(Ok(()))
    }

    fn reject_datagram(
        &mut self,
        bytes: usize,
        reason: Protocol,
        observe: &mut impl FnMut(Event<'id>),
    ) {
        self.statistics.invalid_inputs = self.statistics.invalid_inputs.saturating_add(1);
        observe(Event::RejectedInput { bytes, reason });
    }

    pub(super) fn incoming(
        &mut self,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let Some(input) = self.receive.pending() else {
            return Ok(false);
        };
        if !self.ready() || !self.room(2, OUTPUT_PROGRESS_BYTES) {
            return Ok(false);
        }
        let peer = input.peer;
        let Some((slot, queue)) = self.find_queue(&input.source, peer) else {
            if self.queues.is_full() {
                let bytes = input.bytes;
                let _retired = self.receive.retire();
                self.reject_datagram(bytes, Protocol::Capacity, observe);
                return Ok(true);
            }
            let address = Address::new(input.source.path())?;
            self.queue_new(address, peer, true, now, observe)?;
            return Ok(true);
        };
        if queue.failed_send() {
            // Advertise a fresh queue after the failed outgoing queue retires.
            return Ok(false);
        }
        if queue.source != self.epoch.ok_or(Protocol::NotReady)?.serial {
            return self.announce_queue(slot, now, observe);
        }
        if !queue.announced {
            return Ok(false);
        }
        let seq = self.next_flow.checked_add(1).ok_or(Protocol::Overflow)?;
        let flow = seq.to_be_bytes();
        let bound = input.bound;
        let idle = Bound::new(now, self.limits.idle, self.parent)?;
        self.debts.reserve_slot()?;
        let debt_slot = self
            .debts
            .insert_reserved(Debt {
                flow,
                peer,
                bound,
                written: false,
            })
            .map_err(|r| r.reason)?;
        let key = IncomingKey {
            slot: debt_slot,
            flow,
        };
        if let Err(error) = self.enqueue_incoming(key, bound, observe) {
            let _removed = self.debts.remove_retaining_initial_capacity(debt_slot);
            return Err(error);
        }
        self.next_flow = seq;
        self.queues.get_mut(slot).ok_or(Protocol::Stale)?.idle = idle;
        Ok(true)
    }

    fn enqueue_incoming(
        &mut self,
        key: IncomingKey,
        bound: Bound,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Fault> {
        let (prefix, len) = self.receive.header(key.flow)?;
        let id = self.plan_output(len)?;
        let queue = self
            .transport
            .framing_mut()
            .ok_or(Protocol::NotReady)?
            .send_queue();
        self.receive.enqueue(queue, id, &prefix, len)?;
        self.publish_output(id, len, Role::Incoming(key), bound, observe);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_wire::official::{MessageHeader, communicator::Request};
    use tokio::time::Instant;

    #[test]
    fn incoming_can_transfer_and_restore_original_payload_storage()
    -> Result<(), Box<dyn std::error::Error>> {
        let cap = 512;
        let body_len = 300;
        let peer = [9; 32];
        let flow = [7; 8];
        let mut receiver = Receive::new(cap)?;
        let window = receiver.window()?;
        let mut message = vec![0xe1; body_len];
        MessageHeader::from_total_size(49.into(), body_len)?.encode(&mut message)?;
        let packet_len = PREFIX + body_len;
        gnunet_unix_communicator::encode(
            peer,
            &message,
            body_len,
            &mut window.frame[..packet_len],
        )?;
        window.frame[packet_len] = 0x42; // The native packet has a trailing byte ignored by C.
        let body_address = window.frame[PREFIX..].as_ptr();
        window.pending = Some(Input {
            source: Address::new(b"/tmp/gnunet-unix-storage-test")?,
            peer,
            bytes: packet_len + 1,
            message_end: packet_len,
            bound: Bound {
                until: 1,
                hard: Instant::now(),
            },
        });
        let (header, len) = receiver.header(flow)?;
        let window = receiver.window()?;
        let frame = window.take_frame(&header, len)?;
        let Request::Incoming {
            flow_id,
            peer: actual_peer,
            message: payload,
            ..
        } = Request::decode(frame.bytes())?
        else {
            return Err("expected incoming wire frame".into());
        };
        assert_eq!(flow_id, flow);
        assert_eq!(actual_peer, peer);
        assert_eq!(payload, message);
        assert_eq!(payload.as_ptr(), body_address);
        assert!(frame.retained_bytes() >= cap + HEADROOM);
        window.restore_frame(frame, cap)?;
        assert_eq!(window.frame[PREFIX..].as_ptr(), body_address);
        assert_eq!(window.frame[PREFIX..packet_len], message);
        assert_eq!(window.frame[packet_len], 0);
        assert_eq!(receiver.retire(), Some(packet_len + 1));
        assert!(receiver.window()?.frame.iter().all(|byte| *byte == 0));
        Ok(())
    }
}
