//! Native flow metadata, indexed by the original core and CADET tokens.

mod timeline;
mod work;

use super::{Discovery, Input, Limits, PeerRoute, cadet, core};
use gnunet_types::Error;
use std::{
    collections::{HashMap, hash_map::Entry},
    mem,
    ops::{Index, IndexMut},
};
use timeline::{Ticket, Timeline};
use tokio::time::Instant;
pub(super) use work::Work;
use work::{Membership, WorkQueues};

pub(super) struct Link<'id, 'cadet> {
    flow: core::Flow<'id>,
    connection: Connection<'id, 'cadet>,
    input: Option<Ticket>,
    pub(super) discovery: Option<Discovery<'id>>,
    work: Membership,
}

enum Connection<'id, 'cadet> {
    Unattached(Option<PeerRoute>),
    Attached(Attachment<'id, 'cadet>),
}

pub(super) struct Attachment<'id, 'cadet> {
    channel: cadet::Channel<'cadet>,
    pub(super) state: AttachmentState<'id>,
    pub(super) remote_closed: bool,
}

pub(super) enum AttachmentState<'id> {
    Opening {
        open: core::Open<'id>,
        route: PeerRoute,
        progress: OpeningProgress,
    },
    Bound(core::Peer<'id>),
}

#[derive(Clone, Copy)]
pub(super) enum OpeningProgress {
    WritingCreate(Ticket),
    WaitingForCredit(Ticket),
    Expired,
}

impl AttachmentState<'_> {
    fn timer(&self) -> Option<Ticket> {
        match self {
            Self::Opening {
                progress:
                    OpeningProgress::WritingCreate(timer) | OpeningProgress::WaitingForCredit(timer),
                ..
            } => Some(*timer),
            Self::Opening {
                progress: OpeningProgress::Expired,
                ..
            }
            | Self::Bound(_) => None,
        }
    }
}

impl<'cadet> Attachment<'_, 'cadet> {
    pub(super) const fn channel(&self) -> cadet::Channel<'cadet> {
        self.channel
    }
}

impl<'id, 'cadet> Link<'id, 'cadet> {
    pub(super) const fn flow(&self) -> core::Flow<'id> {
        self.flow
    }

    pub(super) fn select(&mut self, route: PeerRoute) -> Result<(), Error> {
        let Connection::Unattached(selected @ None) = &mut self.connection else {
            return Err(Error::Conflict);
        };
        *selected = Some(route);
        Ok(())
    }

    pub(super) fn selected(&self) -> Option<PeerRoute> {
        match &self.connection {
            Connection::Unattached(selected) => *selected,
            Connection::Attached(_) => None,
        }
    }

    pub(super) fn attachment(&self) -> Option<&Attachment<'id, 'cadet>> {
        match &self.connection {
            Connection::Unattached(_) => None,
            Connection::Attached(attachment) => Some(attachment),
        }
    }

    pub(super) fn attachment_mut(&mut self) -> Option<&mut Attachment<'id, 'cadet>> {
        match &mut self.connection {
            Connection::Unattached(_) => None,
            Connection::Attached(attachment) => Some(attachment),
        }
    }

    pub(super) fn peer(&self) -> Option<core::Peer<'id>> {
        match self.attachment()?.state {
            AttachmentState::Bound(peer) => Some(peer),
            AttachmentState::Opening { .. } => None,
        }
    }

    pub(super) fn remote_closed(&self) -> bool {
        self.attachment().is_some_and(|a| a.remote_closed)
    }

    pub(super) const fn has_input(&self) -> bool {
        self.input.is_some()
    }

    pub(super) fn detached(&self) -> bool {
        self.attachment().is_none() && self.input.is_none() && self.discovery.is_none()
    }
}

struct Received<'id, 'cadet> {
    flow: core::Flow<'id>,
    input: Input<'cadet, 'id>,
}

pub(super) struct Links<'id, 'cadet> {
    rows: Vec<Link<'id, 'cadet>>,
    // A serial selects a candidate in this one owner; full token equality
    // selects the original source. Dense positions never cross native I/O.
    flows: HashMap<u64, usize>,
    channels: HashMap<u64, usize>,
    work: WorkQueues,
    inputs: Timeline<Received<'id, 'cadet>>,
    input_cursor: Option<Ticket>,
    openings: Timeline<core::Flow<'id>>,
    limit: usize,
}

impl<'id, 'cadet> Links<'id, 'cadet> {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            rows: Vec::new(),
            flows: HashMap::new(),
            channels: HashMap::new(),
            work: WorkQueues::default(),
            inputs: Timeline::new(limits.input_timeout),
            input_cursor: None,
            openings: Timeline::new(limits.cadet_send_timeout),
            limit: limits.flows.min(u32::MAX as usize),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Link<'id, 'cadet>> {
        self.rows.iter()
    }

    pub(super) fn schedule(&mut self, index: usize, work: Work) {
        self.work.schedule(&mut self.rows, index, work);
    }

    pub(super) fn notify(&mut self, index: usize) {
        if !self.is_queued_for(index, Work::Transmit) {
            self.schedule(index, Work::Review);
        }
    }

    pub(super) fn has_work(&self, work: Work) -> bool {
        self.work.contains_work(work)
    }

    pub(super) fn is_queued_for(&self, index: usize, work: Work) -> bool {
        self.rows[index].work.is_queued_for(work)
    }

    pub(super) fn take_work(&mut self, work: Work) -> Option<usize> {
        self.work.take(&mut self.rows, work)
    }

    pub(super) fn begin_shutdown(&mut self) {
        for index in 0..self.rows.len() {
            if !self.rows[index].work.is_queued_for(Work::Retire) {
                self.schedule(index, Work::Review);
            }
        }
    }

    pub(super) fn input_count(&self) -> usize {
        self.inputs.len()
    }

    pub(super) fn next_input(&mut self) -> Result<Option<usize>, Error> {
        let Some(ticket) = self.input_cursor.or(self.inputs.first()) else {
            return Ok(None);
        };
        self.input_cursor = self.inputs.next(ticket);
        let input = self.inputs.get(ticket).ok_or(Error::StaleGeneration)?;
        self.flow_index(input.flow)
            .map(Some)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn expired_input(&self, now: Instant) -> Result<Option<usize>, Error> {
        self.expired(&self.inputs, now, |received| received.flow)
    }

    pub(super) fn input(&self, index: usize) -> Option<&Input<'cadet, 'id>> {
        Some(&self.inputs.get(self.rows[index].input?)?.input)
    }

    pub(super) fn input_mut(&mut self, index: usize) -> Option<&mut Input<'cadet, 'id>> {
        Some(&mut self.inputs.get_mut(self.rows[index].input?)?.input)
    }

    pub(super) fn input_deadline(&self, index: usize) -> Option<Instant> {
        self.inputs.deadline(self.rows[index].input?)
    }

    pub(super) fn admit_input(
        &mut self,
        index: usize,
        input: Input<'cadet, 'id>,
    ) -> Result<(), Error> {
        let link = &mut self.rows[index];
        if link.has_input() {
            return Err(Error::Conflict);
        }
        link.input = Some(self.inputs.insert(Received {
            flow: link.flow,
            input,
        })?);
        Ok(())
    }

    pub(super) fn clear_input(&mut self, index: usize) -> Result<(), Error> {
        if let Some(ticket) = self.rows[index].input.take() {
            if self.input_cursor == Some(ticket) {
                self.input_cursor = self.inputs.next(ticket);
            }
            self.inputs.remove(ticket)?;
        }
        Ok(())
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.inputs
            .earliest()
            .into_iter()
            .chain(self.openings.earliest())
            .min()
    }

    pub(super) fn expired_open(&self, now: Instant) -> Result<Option<usize>, Error> {
        self.expired(&self.openings, now, |&flow| flow)
    }

    pub(super) fn has_openings(&self) -> bool {
        self.openings.first().is_some()
    }

    fn expired<T>(
        &self,
        timeline: &Timeline<T>,
        now: Instant,
        flow: impl FnOnce(&T) -> core::Flow<'id>,
    ) -> Result<Option<usize>, Error> {
        if timeline.earliest().is_none_or(|at| at > now) {
            return Ok(None);
        }
        let value = timeline.first().and_then(|ticket| timeline.get(ticket));
        value
            .and_then(|value| self.flow_index(flow(value)))
            .map(Some)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn flow_index(&self, flow: core::Flow<'id>) -> Option<usize> {
        let index = *self.flows.get(&flow.value())?;
        (self.rows[index].flow == flow).then_some(index)
    }

    pub(super) fn get(&self, flow: core::Flow<'id>) -> Option<&Link<'id, 'cadet>> {
        Some(&self.rows[self.flow_index(flow)?])
    }

    pub(super) fn channel_index(&self, channel: cadet::Channel<'cadet>) -> Option<usize> {
        let index = *self.channels.get(&channel.value())?;
        (self.rows[index].attachment()?.channel == channel).then_some(index)
    }

    pub(super) fn insert(&mut self, flow: core::Flow<'id>) -> Result<(), Error> {
        let index = self.rows.len();
        if index == self.limit {
            return Err(Error::Capacity);
        }
        if self.flows.contains_key(&flow.value()) {
            return Err(Error::Conflict);
        }
        if index == self.rows.capacity() {
            let capacity = index.saturating_mul(2).max(1).min(self.limit);
            self.rows
                .try_reserve_exact(capacity - index)
                .map_err(|_| Error::Capacity)?;
        }
        self.flows.try_reserve(1).map_err(|_| Error::Capacity)?;
        // Allow a channel for every retained flow before any native open can
        // queue. Successful channel admission never requires more allocation.
        self.channels
            .try_reserve(index + 1 - self.channels.len())
            .map_err(|_| Error::Capacity)?;
        self.rows.push(Link {
            flow,
            connection: Connection::Unattached(None),
            input: None,
            discovery: None,
            work: Membership::default(),
        });
        self.flows.insert(flow.value(), index);
        Ok(())
    }

    pub(super) fn attach(
        &mut self,
        index: usize,
        channel: cadet::Channel<'cadet>,
        open: core::Open<'id>,
        route: PeerRoute,
    ) -> Result<(), Error> {
        let link = &mut self.rows[index];
        if link.attachment().is_some() {
            return Err(Error::Conflict);
        }
        let Entry::Vacant(entry) = self.channels.entry(channel.value()) else {
            return Err(Error::Conflict);
        };
        let timer = self.openings.insert(link.flow)?;
        entry.insert(index);
        link.connection = Connection::Attached(Attachment {
            channel,
            state: AttachmentState::Opening {
                open,
                route,
                progress: OpeningProgress::WritingCreate(timer),
            },
            remote_closed: false,
        });
        Ok(())
    }

    // Reserve before CADET owns a channel or any part of its original CREATE.
    pub(super) fn reserve_open(&mut self) -> Result<(), Error> {
        self.openings.reserve()
    }

    pub(super) fn open_due(&self, index: usize, now: Instant) -> bool {
        self.rows[index]
            .attachment()
            .and_then(|attachment| attachment.state.timer())
            .and_then(|timer| self.openings.deadline(timer))
            .is_some_and(|at| at <= now)
    }

    pub(super) fn expire_open(&mut self, index: usize) -> Result<(), Error> {
        let attachment = self.rows[index]
            .attachment_mut()
            .ok_or(Error::StaleGeneration)?;
        let AttachmentState::Opening { progress, .. } = &mut attachment.state else {
            return Err(Error::Conflict);
        };
        let (OpeningProgress::WritingCreate(timer) | OpeningProgress::WaitingForCredit(timer)) =
            *progress
        else {
            return Err(Error::StaleGeneration);
        };
        self.openings.remove(timer)?;
        *progress = OpeningProgress::Expired;
        Ok(())
    }

    pub(super) fn bind(&mut self, index: usize, peer: core::Peer<'id>) -> Result<(), Error> {
        let attachment = self.rows[index]
            .attachment_mut()
            .ok_or(Error::StaleGeneration)?;
        let AttachmentState::Opening {
            progress: OpeningProgress::WaitingForCredit(timer),
            ..
        } = attachment.state
        else {
            return Err(Error::NotReady);
        };
        self.openings.remove(timer)?;
        attachment.state = AttachmentState::Bound(peer);
        Ok(())
    }

    pub(super) fn detach(
        &mut self,
        index: usize,
    ) -> Result<Option<Attachment<'id, 'cadet>>, Error> {
        let Connection::Attached(attachment) = mem::replace(
            &mut self.rows[index].connection,
            Connection::Unattached(None),
        ) else {
            return Ok(None);
        };
        let removed = self.channels.remove(&attachment.channel.value());
        debug_assert_eq!(removed, Some(index), "channel must own this flow link");
        if let Some(timer) = attachment.state.timer() {
            self.openings.remove(timer)?;
        }
        Ok(Some(attachment))
    }

    pub(super) fn remove(&mut self, index: usize) -> Result<(), Error> {
        let retired = self.rows.get(index).ok_or(Error::StaleGeneration)?;
        if !retired.detached() {
            return Err(Error::WouldBlock);
        }
        self.work.remove(&mut self.rows, index);
        let last = self.rows.len() - 1;
        if index != last {
            let moved = &self.rows[last];
            let flow_index = self
                .flows
                .get_mut(&moved.flow.value())
                .ok_or(Error::StaleGeneration)?;
            if let Some(attachment) = moved.attachment() {
                *self
                    .channels
                    .get_mut(&attachment.channel.value())
                    .ok_or(Error::StaleGeneration)? = index;
            }
            *flow_index = index;
        }
        let retired = self.rows.swap_remove(index);
        if index != last {
            self.work.moved(&mut self.rows, index);
        }
        let removed = self.flows.remove(&retired.flow.value());
        debug_assert_eq!(removed, Some(index), "flow must own this link");
        Ok(())
    }
}

impl<'id, 'cadet> Index<usize> for Links<'id, 'cadet> {
    type Output = Link<'id, 'cadet>;

    fn index(&self, index: usize) -> &Self::Output {
        &self.rows[index]
    }
}

impl IndexMut<usize> for Links<'_, '_> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.rows[index]
    }
}

#[cfg(test)]
mod tests;
