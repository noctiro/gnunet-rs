//! Immutable outputs and their exact local byte and flow debt accounting.
use super::*;
use gnunet_types::Rejected;
use gnunet_wire::official::{FrameBuffer, FrameInput, FrameParts, cadet::DATA_PREFIX};

#[derive(Clone, Copy)]
pub(super) enum Side {
    Tun,
    Peer,
}

#[derive(Clone, Copy)]
enum Destination {
    Tun {
        tuple: Tuple,
        input: NonZeroU64,
        expires: u64,
    },
    Peer,
}

enum Body {
    Ready(FrameBuffer),
    Submitted(usize),
}

impl Body {
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Ready(frame) => Some(frame.bytes()),
            Self::Submitted(_) => None,
        }
    }

    fn charge(&self) -> usize {
        match self {
            Self::Ready(frame) => frame.retained_bytes(),
            Self::Submitted(charge) => *charge,
        }
    }
}

pub(super) struct Pending {
    pub(super) write: Write,
    pub(super) flow: Flow,
    pub(super) source: NonZeroU64,
    body: Body,
    pub(super) leased: bool,
    input: Option<NonZeroU64>,
    pub(super) expires: u64,
}

impl Pending {
    pub(super) fn leased_locally(&self) -> bool {
        self.leased && matches!(self.body, Body::Ready(_))
    }
}

impl Engine<'_> {
    pub(super) fn capacity(&self, n: usize) -> Result<(), Error> {
        if n > self.limits.output_bytes {
            return Err(Error::Capacity);
        }
        if self
            .tun_queue
            .len()
            .checked_add(self.peer_queue.len())
            .is_none_or(|n| n >= self.limits.output_frames)
            || self
                .queued_bytes
                .checked_add(n)
                .is_none_or(|n| n > self.limits.output_bytes)
        {
            Err(Error::WouldBlock)
        } else {
            Ok(())
        }
    }
    fn queue(
        &mut self,
        destination: Destination,
        flow: &Flow,
        len: usize,
        build: impl FnOnce(usize) -> Result<FrameBuffer, Error>,
    ) -> Result<(), Error> {
        let headroom = match destination {
            Destination::Peer => {
                if len > self.limits.peer_bytes {
                    return Err(Error::TooLarge);
                }
                DATA_PREFIX
            }
            Destination::Tun { .. } => self.tun.as_ref().ok_or(Error::NotReady)?.headroom,
        };
        let minimum_charge = len.checked_add(headroom).ok_or(Error::Overflow)?;
        self.capacity(minimum_charge)?;
        if !Rc::ptr_eq(&self.stamp, &flow.owner) {
            return Err(Error::Stale);
        }
        let expires = match destination {
            Destination::Tun { expires, .. } => expires,
            Destination::Peer => self
                .flows
                .last_sample()
                .ok_or(Error::NotReady)?
                .checked_add(self.limits.input_lifetime)
                .ok_or(Error::Overflow)?,
        };
        let frame = build(headroom)?;
        if frame.len() != len {
            return Err(Error::Malformed);
        }
        let charge = frame.retained_bytes();
        if charge > minimum_charge {
            self.capacity(charge)?;
        }
        let write = Write {
            owner: self.stamp.clone(),
            serial: self.serial()?,
        };
        let q = match destination {
            Destination::Tun { .. } => &mut self.tun_queue,
            Destination::Peer => &mut self.peer_queue,
        };
        q.try_reserve(1).map_err(|_| Error::Capacity)?;
        let (source, input) = match destination {
            Destination::Tun { tuple, input, .. } => {
                let source = self.tun.as_ref().ok_or(Error::NotReady)?.token.serial;
                // Publish the tuple only once the corresponding output is
                // guaranteed space. Neither side can be visible on refusal.
                self.flows.queue_write(flow, Some(tuple))?;
                (source, Some(input))
            }
            Destination::Peer => (self.flows.queue_write(flow, None)?, None),
        };
        self.queued_bytes += charge;
        q.push_back(Pending {
            write,
            flow: flow.clone(),
            source,
            body: Body::Ready(frame),
            leased: false,
            input,
            expires,
        });
        Ok(())
    }

    pub(super) fn queue_tun(
        &mut self,
        flow: &Flow,
        tuple: Tuple,
        input: NonZeroU64,
        expires: u64,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), Error> {
        self.queue(
            Destination::Tun {
                tuple,
                input,
                expires,
            },
            flow,
            len,
            |headroom| {
                let mut packet = FrameBuffer::zeroed(len, headroom)?;
                if encode(&mut packet)? != len {
                    return Err(Error::Conflict);
                }
                Ok(packet)
            },
        )
    }

    pub(super) fn queue_peer(
        &mut self,
        flow: &Flow,
        af: AfProfile,
        message: PeerMessage<'_>,
    ) -> Result<(), Error> {
        let n = message.encoded_len()?;
        self.queue(Destination::Peer, flow, n, |headroom| {
            let mut bytes = FrameBuffer::zeroed(n, headroom)?;
            message.encode_with_profile(&mut bytes, af)?;
            Ok(bytes)
        })
    }

    pub(super) fn queue_peer_parts(
        &mut self,
        flow: &Flow,
        frame: FrameParts<'_>,
    ) -> Result<(), Error> {
        self.queue(Destination::Peer, flow, frame.encoded_len(), |headroom| {
            let [prefix, suffix] = frame.slices();
            FrameBuffer::copy_from_parts_with_headroom(prefix, suffix, headroom)
        })
    }
    fn output(queue: &mut VecDeque<Pending>) -> Option<Output<'_>> {
        let p = queue.front_mut()?;
        let bytes = p.body.bytes()?;
        p.leased = true;
        Some(Output {
            write: p.write.clone(),
            flow: p.flow.clone(),
            bytes,
            expires: MonoInstant(p.expires),
        })
    }
    /// Original immutable whole IP packet; never retry a suffix as a new packet.
    pub fn tun_output(&mut self) -> Option<Output<'_>> {
        Self::output(&mut self.tun_queue)
    }
    /// Original immutable official CADET message, never replayed on another MQ.
    pub fn peer_output(&mut self) -> Option<Output<'_>> {
        Self::output(&mut self.peer_queue)
    }

    /// Transfer a leased peer frame to the original CADET source.
    ///
    /// The port receives the original allocation with space for the CADET
    /// envelope. Admission moves the bytes out of this engine. The original
    /// write token and its queue budget remain until write or source retirement.
    ///
    /// # Errors
    /// Returns `Stale` unless the token is for the original source's leased
    /// queue head and the frame is still local. A port refusal must return the
    /// original frame unchanged. A changed length or allocation charge returns
    /// `Conflict` and retains the original write debt for retirement.
    pub fn submit_peer<T>(
        &mut self,
        source: &Source,
        write: &Write,
        submit: impl FnOnce(FrameBuffer) -> Result<T, Rejected<FrameBuffer>>,
    ) -> Result<T, Error> {
        self.valid_source(source)?;
        Self::submit(&mut self.peer_queue, source.serial, write, |body| {
            submit(body).map_err(|rejected| (rejected.value, rejected.reason))
        })
    }

    /// Offer one leased IP packet to its original TUN or helper writer.
    ///
    /// The port may fill its reserved prefix and take the backing allocation.
    /// Successful submission retains the write and flow debts until the port
    /// reports a complete write, a proven unsent result or physical loss.
    ///
    /// # Errors
    /// A stale lease or an already submitted packet returns `Stale`. The port
    /// must leave the original input unchanged on refusal. A refused transfer
    /// that changed the packet length or allocation charge returns `Conflict`.
    pub fn submit_tun<T, E: From<Error>>(
        &mut self,
        tun: &Tun,
        write: &Write,
        submit: impl FnOnce(FrameInput<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        self.valid_tun(tun)?;
        Self::submit(&mut self.tun_queue, tun.serial, write, |mut body| {
            submit(body.input()).map_err(|reason| (body, reason))
        })
    }

    fn submit<T, E: From<Error>>(
        queue: &mut VecDeque<Pending>,
        source: NonZeroU64,
        write: &Write,
        submit: impl FnOnce(FrameBuffer) -> Result<T, (FrameBuffer, E)>,
    ) -> Result<T, E> {
        let pending = queue.front_mut().ok_or(Error::Stale)?;
        if pending.source != source || pending.write != *write || !pending.leased {
            return Err(Error::Stale.into());
        }
        let Body::Ready(body) = &mut pending.body else {
            return Err(Error::Stale.into());
        };
        let len = body.len();
        let charge = body.retained_bytes();
        let body = core::mem::take(body);
        pending.body = Body::Submitted(charge);
        match submit(body) {
            Ok(accepted) => Ok(accepted),
            Err((value, reason)) => {
                if value.len() != len || value.retained_bytes() != charge {
                    return Err(Error::Conflict.into());
                }
                pending.body = Body::Ready(value);
                Err(reason)
            }
        }
    }
    fn take_output(
        &mut self,
        side: Side,
        write: &Write,
        release: impl FnOnce(&Pending, &mut Record),
    ) -> Result<Pending, Error> {
        if !Rc::ptr_eq(&self.stamp, &write.owner) {
            return Err(Error::Stale);
        }
        let q = match side {
            Side::Tun => &mut self.tun_queue,
            Side::Peer => &mut self.peer_queue,
        };
        let p = q.front().ok_or(Error::Stale)?;
        if p.write != *write || !p.leased {
            return Err(Error::Stale);
        }
        self.flows
            .edit(p.flow.slot, |r| {
                if r.serial != p.flow.serial {
                    return Err(Error::Stale);
                }
                r.writes -= 1;
                release(p, r);
                Ok(())
            })
            .ok_or(Error::Stale)??;
        let p = q.pop_front().ok_or(Error::Stale)?;
        self.queued_bytes -= p.body.charge();
        Ok(p)
    }

    fn written(&mut self, side: Side, write: &Write) -> Result<(), Error> {
        self.take_output(side, write, |p, r| {
            if let Some(input) = p.input
                && let Some(receipt) = &mut r.receipt
                && receipt.serial == input
                && !r.closing
            {
                receipt.written();
            }
        })?;
        Ok(())
    }
    /// Actual original complete packet write, not remote TCP/UDP acceptance.
    pub fn tun_written(&mut self, tun: &Tun, write: &Write) -> Result<(), Error> {
        self.valid_tun(tun)?;
        if self
            .tun_queue
            .front()
            .is_none_or(|p| p.source != tun.serial)
        {
            return Err(Error::Stale);
        }
        self.written(Side::Tun, write)
    }
    /// Actual original complete native message write, not peer processing.
    pub fn peer_written(&mut self, source: &Source, write: &Write) -> Result<(), Error> {
        self.valid_source(source)?;
        if self
            .peer_queue
            .front()
            .is_none_or(|p| p.source != source.serial)
        {
            return Err(Error::Stale);
        }
        self.written(Side::Peer, write)
    }
    fn unsent(&mut self, side: Side, write: &Write, error: Error) -> Result<(), Error> {
        let p = self.take_output(side, write, |_, _| {})?;
        self.close_slot(p.flow.slot, Some(error));
        Ok(())
    }
    /// Actual original native port proved this whole packet transferred no byte
    /// (Unsent). Logical expiry alone is insufficient proof. Positive short write
    /// requires actual TUN close and tun_lost instead of this callback.
    pub fn tun_unsent(&mut self, tun: &Tun, write: &Write, error: Error) -> Result<(), Error> {
        self.valid_tun(tun)?;
        if self
            .tun_queue
            .front()
            .is_none_or(|p| p.source != tun.serial)
        {
            return Err(Error::Stale);
        }
        self.unsent(Side::Tun, write, error)
    }
    /// Actual original MQ port proved zero exposure and retired that immutable
    /// frame. An admitted partial suffix must drain or the MQ must really close.
    pub fn peer_unsent(
        &mut self,
        source: &Source,
        write: &Write,
        error: Error,
    ) -> Result<(), Error> {
        self.valid_source(source)?;
        if self
            .peer_queue
            .front()
            .is_none_or(|p| p.source != source.serial)
        {
            return Err(Error::Stale);
        }
        self.unsent(Side::Peer, write, error)
    }

    pub(super) fn retain_outputs(
        &mut self,
        side: Side,
        mut keep: impl FnMut(&Pending, &mut Record) -> bool,
    ) {
        let queue = match side {
            Side::Tun => &mut self.tun_queue,
            Side::Peer => &mut self.peer_queue,
        };
        queue.retain(|p| {
            let Some(keep) = self.flows.edit(p.flow.slot, |r| {
                debug_assert_eq!(r.serial, p.flow.serial);
                if keep(p, r) {
                    true
                } else {
                    self.queued_bytes -= p.body.charge();
                    r.writes -= 1;
                    false
                }
            }) else {
                debug_assert!(false, "queued output must pin its flow");
                return true;
            };
            keep
        });
    }

    pub(super) fn drop_closing_outputs(&mut self) {
        for side in [Side::Tun, Side::Peer] {
            self.retain_outputs(side, |p, r| p.leased || !r.closing);
        }
    }

    pub(super) fn peer_output_deadline(&self) -> Option<u64> {
        // The TUN write shares its exact deadline with the input receipt.
        // Peer writes are in deadline order. Only the leased head can survive
        // its flow's close without counting as another logical wake.
        self.peer_queue
            .iter()
            .find(|p| self.flows.get(p.flow.slot).is_some_and(|r| !r.closing))
            .map(|p| p.expires)
    }

    pub(super) fn expire_peer_outputs(&mut self, now: u64) -> bool {
        let mut closed = false;
        for p in self.peer_queue.iter().take_while(|p| p.expires <= now) {
            closed |= self.flows.edit(p.flow.slot, |r| {
                if r.closing {
                    return false;
                }
                r.request_close(Some(Error::Deadline));
                true
            }) == Some(true);
        }
        closed
    }
}
