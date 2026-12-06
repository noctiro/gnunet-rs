//! Bounded fanout and delivery work for retained originals.

use crate::{
    cadet,
    core::{
        Hash, RetainedId, Room, ServiceDetachedAnswer, ServiceRequestAnswer, Source,
        archive::{CommittedRoomHistory, GraphOriginal},
    },
};
use gnunet_types::Error as Fault;
use std::{collections::VecDeque, num::NonZeroU64};
use tokio::time::Instant;

pub(super) mod app_queue;
mod fanout;
pub(super) mod frame;
mod pool;
pub(super) use fanout::Fanout;
pub(super) use pool::{TaskId, Tasks};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ArchivedOriginal<'c> {
    room: Room<'c>,
    hash: Hash,
    accepted: NonZeroU64,
}

impl<'c> ArchivedOriginal<'c> {
    pub(super) fn new(room: Room<'c>, original: GraphOriginal) -> Self {
        Self {
            room,
            hash: *original.hash(),
            accepted: original.sequence(),
        }
    }

    pub(super) fn location(self, history: CommittedRoomHistory<'_, '_>) -> Option<GraphOriginal> {
        history
            .detached_original_location(&self.hash)
            .filter(|original| original.sequence() == self.accepted)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum OutputOriginal<'c> {
    Resident(RetainedId<'c>),
    Archived(ArchivedOriginal<'c>),
}

impl<'c> OutputOriginal<'c> {
    pub(super) const fn room(self) -> Room<'c> {
        match self {
            Self::Resident(original) => original.room(),
            Self::Archived(original) => original.room,
        }
    }

    pub(super) const fn resident(self) -> Option<RetainedId<'c>> {
        match self {
            Self::Resident(original) => Some(original),
            Self::Archived(_) => None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum PeerAnswer<'c> {
    Resident(ServiceRequestAnswer<'c>),
    Archived(ServiceDetachedAnswer<'c>),
}

impl<'c> PeerAnswer<'c> {
    pub(super) fn pins(self, hash: &Hash, id: Option<RetainedId<'c>>) -> bool {
        match self {
            Self::Resident(answer) => {
                id == Some(answer.original()) || answer.request().hash() == hash
            }
            Self::Archived(answer) => answer.request().hash() == hash,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Delivery<'c> {
    Notification {
        original: RetainedId<'c>,
        recent: bool,
    },
    Get {
        original: OutputOriginal<'c>,
        requester: Source<'c>,
    },
    HistoryReplay(ArchivedOriginal<'c>),
    PeerRequest {
        room: Room<'c>,
        answer: PeerAnswer<'c>,
    },
}

impl<'c> Delivery<'c> {
    pub(super) fn original(self) -> OutputOriginal<'c> {
        match self {
            Self::Notification { original, .. } => OutputOriginal::Resident(original),
            Self::Get { original, .. } => original,
            Self::HistoryReplay(original) => OutputOriginal::Archived(original),
            Self::PeerRequest {
                answer: PeerAnswer::Resident(answer),
                ..
            } => OutputOriginal::Resident(answer.original()),
            Self::PeerRequest {
                room,
                answer: PeerAnswer::Archived(answer),
            } => OutputOriginal::Archived(ArchivedOriginal::new(room, answer.selected())),
        }
    }

    pub(super) const fn is_recent(&self) -> bool {
        matches!(self, Self::Notification { recent: true, .. })
    }

    fn pins(self, room: Room<'c>, hash: &Hash, id: Option<RetainedId<'c>>) -> bool {
        match self {
            Self::PeerRequest {
                room: owner,
                answer,
            } => owner == room && answer.pins(hash, id),
            _ => id.is_some() && self.original().resident() == id,
        }
    }

    fn covers(&self, next: &Self) -> bool {
        self.original() == next.original()
            && (matches!(self, Self::Notification { .. } | Self::HistoryReplay(_)) || self == next)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Destination<'c> {
    App {
        row: usize,
        source: Source<'c>,
    },
    Peer {
        row: usize,
        channel: cadet::Channel<'c>,
    },
}

#[derive(Clone, Copy)]
pub(super) enum Lane {
    App(usize),
    Peer(usize),
}

impl Destination<'_> {
    const fn lane(self) -> Lane {
        match self {
            Self::App { row, .. } => Lane::App(row),
            Self::Peer { row, .. } => Lane::Peer(row),
        }
    }
}

pub(super) struct Task<'c> {
    pub sequence: u64,
    pub delivery: Delivery<'c>,
    pub destination: Destination<'c>,
    pub queued: bool,
    pub until: Instant,
}

impl<'c> Task<'c> {
    pub(super) const fn pending_requester(&self) -> Option<Source<'c>> {
        match self.delivery {
            Delivery::Get { requester, .. } if !self.queued => Some(requester),
            _ => None,
        }
    }

    pub(super) fn pins(&self, room: Room<'c>, hash: &Hash, id: Option<RetainedId<'c>>) -> bool {
        !self.queued && self.delivery.pins(room, hash, id)
    }
}

pub(super) struct LiveMessage<'c> {
    pub original: RetainedId<'c>,
    pub route: LiveRoute<'c>,
}

#[derive(Clone, Copy)]
pub(super) struct LiveRoute<'c> {
    pub exclude: Option<cadet::Channel<'c>>,
    pub recent: bool,
}

pub(super) struct LiveMessages<'c> {
    limit: usize,
    pending: VecDeque<LiveMessage<'c>>,
}

/// A reserved queue cell. Failed Core admission leaves no pending work.
pub(super) struct LiveAdmission<'a, 'c> {
    pending: &'a mut VecDeque<LiveMessage<'c>>,
    route: LiveRoute<'c>,
}

impl<'c> LiveAdmission<'_, 'c> {
    pub(super) fn commit(self, original: RetainedId<'c>) {
        self.pending.push_back(LiveMessage {
            original,
            route: self.route,
        });
    }
}

impl<'c> LiveMessages<'c> {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            limit,
            pending: VecDeque::new(),
        }
    }

    pub(super) fn reserve(
        &mut self,
        original: Option<RetainedId<'c>>,
        route: LiveRoute<'c>,
    ) -> Result<Option<LiveAdmission<'_, 'c>>, Fault> {
        if original.is_some_and(|id| self.contains(id)) {
            return Ok(None);
        }
        if self.pending.len() == self.limit {
            return Err(Fault::Capacity);
        }
        if self.pending.len() == self.pending.capacity() {
            let growth = self
                .pending
                .len()
                .max(1)
                .min(self.limit - self.pending.len());
            self.pending
                .try_reserve_exact(growth)
                .map_err(|_| Fault::Capacity)?;
        }
        Ok(Some(LiveAdmission {
            pending: &mut self.pending,
            route,
        }))
    }

    pub(super) fn contains(&self, id: RetainedId<'c>) -> bool {
        self.pending.iter().any(|message| message.original == id)
    }

    pub(super) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(super) fn at(&self, index: usize) -> Option<&LiveMessage<'c>> {
        self.pending.get(index)
    }

    pub(super) fn finish(&mut self, index: usize) {
        self.pending.remove(index);
    }

    pub(super) fn discard_room(&mut self, room: Room<'c>) {
        self.pending
            .retain(|message| message.original.room() != room);
    }

    pub(super) fn clear(&mut self) {
        self.pending.clear();
    }
}
