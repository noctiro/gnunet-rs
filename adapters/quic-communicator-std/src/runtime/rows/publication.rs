//! TRANSPORT output that is held by its original row while the MQ is full.
use super::{ConnectionPhase, FlowId, Incoming, PackedSlot, Protocol, Rows};
use crate::runtime::{
    Address, AdmissionCredit, Event, Fault, Instant, MonoInstant, Request, Runtime, ipc, micros,
    queue,
};
use std::num::NonZeroU16;

#[derive(Default)]
pub(super) struct Publications {
    first: Option<PackedSlot>,
    last: Option<PackedSlot>,
}

pub(super) struct Wait {
    bytes: NonZeroU16,
    previous: Option<PackedSlot>,
    next: Option<PackedSlot>,
}

impl Rows<'_> {
    fn defer_publication(&mut self, slot: PackedSlot, bytes: usize) -> Result<(), Protocol> {
        let bytes = u16::try_from(bytes)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(Protocol::TooLarge)?;
        let row = self.packed.get_mut(slot).ok_or(Protocol::Stale)?;
        if row.publication.is_some() {
            return Err(Protocol::Conflict);
        }
        let previous = self.publications.last;
        row.publication = Some(Wait {
            bytes,
            previous,
            next: None,
        });
        if let Some(previous) = previous {
            self.waiting_mut(previous)?.next = Some(slot);
        } else {
            self.publications.first = Some(slot);
        }
        self.publications.last = Some(slot);
        Ok(())
    }

    fn waiting_mut(&mut self, slot: PackedSlot) -> Result<&mut Wait, Protocol> {
        self.packed
            .get_mut(slot)
            .and_then(|row| row.publication.as_mut())
            .ok_or(Protocol::Stale)
    }

    pub(in crate::runtime) fn cancel_publication(
        &mut self,
        slot: PackedSlot,
    ) -> Result<(), Protocol> {
        let row = self.packed.get_mut(slot).ok_or(Protocol::Stale)?;
        let Some(wait) = row.publication.take() else {
            return Ok(());
        };
        if let Some(previous) = wait.previous {
            self.waiting_mut(previous)?.next = wait.next;
        } else {
            self.publications.first = wait.next;
        }
        if let Some(next) = wait.next {
            self.waiting_mut(next)?.previous = wait.previous;
        } else {
            self.publications.last = wait.previous;
        }
        Ok(())
    }

    pub(in crate::runtime) fn discard_publications(&mut self) {
        if self.publications.first.is_some() {
            for row in self.packed.values_mut() {
                row.publication = None;
            }
            self.publications = Publications::default();
        }
    }

    pub(super) fn first_publication(&self) -> Result<Option<(PackedSlot, usize)>, Protocol> {
        let Some(slot) = self.publications.first else {
            return Ok(None);
        };
        let wait = self
            .packed
            .get(slot)
            .and_then(|row| row.publication.as_ref())
            .ok_or(Protocol::Stale)?;
        Ok(Some((slot, usize::from(wait.bytes.get()))))
    }
}

pub(super) enum Offer {
    New,
    FirstWaiting,
}

impl<'id> Runtime<'id, '_, '_, '_, '_> {
    pub(in crate::runtime) fn acknowledge_incoming(
        &mut self,
        id: [u8; 8],
        peer: [u8; 32],
    ) -> Result<(), Fault> {
        let id = FlowId(id);
        let slot = self.rows.flows.slot(id).ok_or(Protocol::Stale)?;
        let change = self
            .rows
            .schedule
            .edit(&mut self.rows.packed, slot)
            .ok_or(Protocol::Stale)?;
        let row = &mut *change.row;
        let incoming = row
            .incoming()
            .filter(|incoming| incoming.id == id)
            .ok_or(Protocol::Stale)?;
        if row.peer() != Some(peer) || !incoming.written {
            return Err(Protocol::Conflict.into());
        }
        self.links
            .get_mut(row.link().ok_or(Protocol::Stale)?)
            .ok_or(Protocol::Stale)?
            .release_frame(incoming.frame)?;
        row.incoming = None;
        row.input = None;
        row.request_application();
        self.rows.flows.remove(id, slot);
        self.rows.flows.reclaim();
        Ok(())
    }

    pub(super) fn poll_publications(
        &mut self,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        let mut progress = false;
        while self.ready
            && let Some((slot, bytes)) = self.rows.first_publication()?
            && self.ipc.room_for(bytes)
        {
            self.rows.cancel_publication(slot)?;
            progress |= self.publish_connection(slot, Offer::FirstWaiting, now, observe)?;
        }
        Ok(progress)
    }

    pub(super) fn publish_connection(
        &mut self,
        slot: PackedSlot,
        offer: Offer,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        if !self.ready {
            return Ok(false);
        }
        let wait_first = matches!(offer, Offer::New) && self.rows.publications.first.is_some();
        let change = self
            .rows
            .schedule
            .edit(&mut self.rows.packed, slot)
            .ok_or(Protocol::Stale)?;
        let row = &mut *change.row;
        let ConnectionPhase::Established(link) = row.connection else {
            return Ok(false);
        };
        if row.publication.is_some() {
            return Ok(false);
        }

        let link = self.links.get(link).ok_or(Protocol::Stale)?;
        let mut progress = false;
        if !row.advertised
            && let Some(peer) = row.peer()
            && link.may_send(now)?
        {
            let canonical = Address::new(self.links.profile(), row.route.label())?.canonical()?;
            let available = row.send.is_none();
            let request =
                Request::QueueSetup(queue(row, u64::from(available))?, canonical.as_bytes());
            let bytes = request.encoded_len()?;
            if wait_first || !self.ipc.room_for(bytes) {
                drop(change);
                self.rows.defer_publication(slot, bytes)?;
                return Ok(false);
            }
            self.ipc
                .enqueue(request, ipc::Role::Queue(row.id), row.hard)?;
            row.advertised = true;
            row.admission = if available {
                AdmissionCredit::Available
            } else {
                AdmissionCredit::Withheld
            };
            row.hard = self.hard;
            observe(Event::Queue {
                epoch: self.epoch,
                queue: row.id,
                peer,
                inbound: row.inbound(),
            });
            progress = true;
        }
        if row.advertised
            && row.incoming.is_none()
            && let Some(frame) = link.frame(now)?
        {
            let hard = match row.input {
                Some(hard) => hard,
                None => Instant::now()
                    .checked_add(self.limits.operation)
                    .ok_or(Protocol::Overflow)?
                    .min(self.hard),
            };
            let peer = row.peer().ok_or(Protocol::Stale)?;
            let validity = micros(self.limits.idle)?;
            let request = |flow_id| Request::Incoming {
                flow_control: true,
                flow_id,
                validity,
                peer,
                neighbour: peer,
                message: frame.bytes,
            };
            let bytes = request([0; 8]).encoded_len()?;
            if wait_first || !self.ipc.room_for(bytes) {
                row.input = Some(hard);
                drop(change);
                self.rows.defer_publication(slot, bytes)?;
                return Ok(progress);
            }

            let next = self
                .rows
                .next_flow
                .checked_add(1)
                .ok_or(Protocol::Overflow)?;
            let flow = next.to_be_bytes();
            // Reserve the exact callback binding before copying the original frame.
            let id = FlowId(flow);
            let binding = self.rows.flows.prepare(id)?;
            self.ipc
                .enqueue(request(flow), ipc::Role::Incoming(flow), hard)?;
            row.incoming = Some(Incoming {
                id,
                frame: frame.id,
                written: false,
                hard,
            });
            binding.insert(slot);
            self.rows.next_flow = next;
            progress = true;
        }
        Ok(progress)
    }
}
