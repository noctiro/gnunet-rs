//! Select a carrier that can send the next frame of the original job.

use crate::engine::{Engine, Job, Peer, Span, communicator, dv_bridge, p2p};
use crate::{dv::BoxMtu, outbound::Retry};
use core::cell::OnceCell;
use gnunet_client::transport::send_preference;
use gnunet_types::Error;

pub(super) enum Carrier {
    Direct {
        queue: usize,
        reliable: bool,
    },
    Virtual {
        path: dv_bridge::PathId,
        staging: Staging,
    },
}

impl Carrier {
    pub(super) const fn queue(&self) -> Option<usize> {
        match self {
            Self::Direct { queue, .. } => Some(*queue),
            Self::Virtual { .. } => None,
        }
    }
}

pub(super) enum Staging {
    Original,
    Encode { room: usize, headroom: usize },
}

impl Staging {
    fn fit(room: usize, frame: &SendFrame, mtu: BoxMtu, job: &Job) -> Option<Self> {
        if matches!(frame.envelope, Envelope::Plain) && job.message.virtual_handoff_cost() <= room {
            return Some(Self::Original);
        }
        let spare = room.checked_sub(frame.network_len)?;
        let box_prefix = mtu.overhead();
        // Reserve complete prefixes so downstream encoders can reuse the buffer.
        let headroom = [box_prefix + communicator::SEND_PREFIX_LEN, box_prefix]
            .into_iter()
            .find(|&prefix| prefix <= spare)
            .unwrap_or(0);
        Some(Self::Encode { room, headroom })
    }
}

pub(super) struct SelectedSend {
    pub(super) carrier: Carrier,
    pub(super) frame: SendFrame,
    pub(super) slot_limit: usize,
}

#[derive(Clone, Copy)]
pub(super) enum Envelope {
    Plain,
    Reliable,
    Fragment,
}

pub(super) struct SendFrame {
    pub(super) envelope: Envelope,
    pub(super) needs_ack: bool,
    pub(super) retry: Option<Retry>,
    pub(super) span: Span,
    pub(super) network_len: usize,
    pub(super) debit: u64,
}

struct Demand<'a> {
    job: &'a Job,
    fresh: Span,
    fresh_ack_room: OnceCell<bool>,
    due_retry: OnceCell<Option<Retry>>,
    flow_blocked: bool,
}

impl Demand<'_> {
    fn frame(
        &mut self,
        engine: &Engine,
        peer: &Peer,
        now: u64,
        mtu: usize,
        reliable: bool,
    ) -> Result<Option<SendFrame>, Error> {
        let job = self.job;
        let control = job.traffic.is_control();
        let needs_ack = !control && !reliable && job.preferences & send_preference::UNRELIABLE == 0;
        let (candidate, retry) = if self.fresh.len() != 0
            && (!needs_ack
                || *self
                    .fresh_ack_room
                    .get_or_init(|| engine.remote_acks.room(job.id, job.peer_slot)))
        {
            (self.fresh, None)
        } else {
            let Some(retry) = *self
                .due_retry
                .get_or_init(|| engine.remote_acks.next(job.id, now, job.coverage.as_ref()?))
            else {
                return Ok(None);
            };
            (retry.span, Some(retry))
        };
        let reliable_prefix = usize::from(needs_ack) * p2p::RELIABLE_HEADER_LEN;
        let length = job.message.len();
        let (envelope, span, prefix) = if job.fragment.is_some() || length + reliable_prefix > mtu {
            if control || mtu <= p2p::FRAGMENT_HEADER_LEN {
                return Ok(None);
            }
            let chunk = candidate.len().min(mtu - p2p::FRAGMENT_HEADER_LEN);
            (
                Envelope::Fragment,
                Span {
                    start: candidate.start,
                    end: candidate.start + chunk,
                },
                p2p::FRAGMENT_HEADER_LEN,
            )
        } else {
            let envelope = if needs_ack {
                Envelope::Reliable
            } else {
                Envelope::Plain
            };
            (
                envelope,
                Span {
                    start: 0,
                    end: length,
                },
                reliable_prefix,
            )
        };
        if span.end > length || span.len() == 0 {
            return Err(Error::InvalidInput);
        }
        let network_len = span.len() + prefix;
        let mut debit = peer.outbound_used;
        if !job.traffic.bypasses_flow() {
            debit = debit
                .checked_add(network_len as u64)
                .ok_or(Error::Overflow)?;
            if debit > peer.outbound_window {
                self.flow_blocked = true;
                return Ok(None);
            }
        }
        Ok(Some(SendFrame {
            envelope,
            needs_ack,
            retry,
            span,
            network_len,
            debit,
        }))
    }
}

impl Engine {
    pub(super) fn select_send(
        &mut self,
        job: &Job,
        now: u64,
    ) -> Result<Option<SelectedSend>, Error> {
        let p = job.peer_slot;
        let peer = &self.peers[p];
        let control = job.traffic.is_control();
        let slot_limit = self.limits.message_limit(control);
        // The shared FIFO owes CORE credit only until the first attempt. A
        // direct send also publishes a communicator frame and retains its ACK.
        let credit = usize::from(job.core.is_some());
        if !self.output.room_within(credit, slot_limit)
            || (job.traffic.is_transfer() && !self.dv_bridge.direct_transfer_room())
        {
            return Ok(None);
        }
        let mut demand = Demand {
            job,
            fresh: Span {
                start: job.fresh_offset(),
                end: job.message.len(),
            },
            fresh_ack_room: OnceCell::new(),
            due_retry: OnceCell::new(),
            flow_blocked: false,
        };
        let bound = job.traffic.route();
        if self.callbacks.room(slot_limit)
            && self.output.room_within(credit + 1, slot_limit)
            && let Some((queue, reliable, frame)) = self.select_direct(&mut demand, peer, now)?
        {
            return Ok(Some(SelectedSend {
                carrier: Carrier::Direct { queue, reliable },
                frame,
                slot_limit,
            }));
        }
        if bound.is_none()
            && self.dv_bridge.virtual_room(slot_limit)
            && let Some((path, mtu)) = self.virtual_path(p, now)
            && let Some(frame) = demand.frame(self, peer, now, mtu.inner(), false)?
            && let Some(staging) = Staging::fit(
                self.limits
                    .byte_limit(control)
                    .saturating_sub(self.buffered_bytes()),
                &frame,
                mtu,
                job,
            )
        {
            return Ok(Some(SelectedSend {
                carrier: Carrier::Virtual { path, staging },
                frame,
                slot_limit,
            }));
        }
        if demand.flow_blocked {
            // A real FLOW exchange can correct the remaining outbound window.
            self.peers[p].flow_dirty = true;
            self.peers[p].flow_next = self.peers[p].flow_next.min(now);
        }
        Ok(None)
    }

    fn select_direct(
        &self,
        demand: &mut Demand<'_>,
        peer: &Peer,
        now: u64,
    ) -> Result<Option<(usize, bool, SendFrame)>, Error> {
        let traffic = demand.job.traffic;
        let bound = traffic.route();
        let unbound = bound.is_none().then(|| self.routes.peer_indices(peer.id()));
        let candidates = bound
            .and_then(|serial| self.routes.position(serial))
            .into_iter()
            .chain(unbound.into_iter().flatten());
        let mut selected: Option<(usize, bool, SendFrame)> = None;
        for index in candidates {
            let route = &self.routes[index];
            // Priority compares all viable queues for this peer. Keep the first on ties.
            if selected.as_ref().is_some_and(|(current, _, _)| {
                route.description.priority <= self.routes[*current].description.priority
            }) || route.description.peer != peer.id()
                || (!route.unlimited && route.available == 0)
                || (!traffic.is_control() && route.valid_until() <= now)
            {
                continue;
            }
            let Ok(client) = self.client(&route.owner) else {
                continue;
            };
            let reliable = self.clients[client].reliable;
            let mtu = (route.description.mtu as usize).min(communicator::MAX_INCOMING_MESSAGE_LEN);
            if let Some(frame) = demand.frame(self, peer, now, mtu, reliable)? {
                selected = Some((index, reliable, frame));
            }
        }
        Ok(selected)
    }
}
