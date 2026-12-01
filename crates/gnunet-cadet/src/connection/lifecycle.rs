//! Per-route establishment, teardown notices, and reclaimable state.

use super::{NeighborRef, Phase, RouteRecord, frames::RouteIndex};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::cadet_peer::{
    CONNECTION_BROKEN_LEN, CONNECTION_CONTROL_LEN, PeerMessage,
};

#[derive(Clone, Copy)]
pub(super) struct Retry {
    at: MonoInstant,
    delay: u64,
    exposed: bool,
    waiting_for_frame: bool,
}

impl Retry {
    pub(super) const fn new(at: MonoInstant, delay: u64) -> Self {
        Self {
            at,
            delay,
            exposed: false,
            waiting_for_frame: false,
        }
    }

    pub(super) fn expose(&mut self) {
        self.exposed = true;
    }

    pub(super) fn defer(&mut self, now: MonoInstant, maximum: u64) {
        debug_assert!(!self.waiting_for_frame);
        self.at = MonoInstant(now.0.saturating_add(self.delay));
        self.delay = self.delay.saturating_mul(2).min(maximum);
    }

    pub(super) fn deadline(self) -> Option<MonoInstant> {
        (!self.waiting_for_frame).then_some(self.at)
    }

    pub(super) const fn needs_frame(self) -> bool {
        self.waiting_for_frame
    }

    pub(super) fn request_frame(&mut self) {
        self.waiting_for_frame = true;
    }

    pub(super) fn frame_queued(&mut self) {
        self.waiting_for_frame = false;
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReclaimLinks {
    pub(super) previous: Option<RouteIndex>,
    pub(super) next: Option<RouteIndex>,
}

#[derive(Clone, Copy)]
pub(super) enum RouteState {
    Signing,
    OriginOpening(Retry),
    RelayOpening,
    AckPending,
    Ready,
    Retiring(Notices),
    Releasable(ReclaimLinks),
}

impl RouteState {
    pub(super) const fn phase(self) -> Phase {
        match self {
            Self::Signing => Phase::Signing,
            Self::OriginOpening(_) | Self::RelayOpening => Phase::Opening,
            Self::AckPending => Phase::AckPending,
            Self::Ready => Phase::Ready,
            Self::Retiring(_) | Self::Releasable(_) => Phase::Retired,
        }
    }

    pub(super) const fn is_retired(self) -> bool {
        matches!(self, Self::Retiring(_) | Self::Releasable(_))
    }

    pub(super) const fn awaits_create_exposure(self) -> bool {
        match self {
            Self::Signing => true,
            Self::OriginOpening(retry) => !retry.exposed,
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Hop {
    Previous,
    Next,
}

impl Hop {
    pub(super) const BOTH: [Self; 2] = [Self::Previous, Self::Next];

    pub(super) fn neighbor<const P: usize>(self, route: &RouteRecord<P>) -> Option<NeighborRef> {
        match self {
            Self::Previous => route.previous_neighbor(),
            Self::Next => route.next_neighbor(),
        }
    }
}

pub(super) enum Retirement {
    Remote,
    LocalClose,
    RelayIdle,
    NeighborLost(Hop),
}

impl Retirement {
    pub(super) fn notices<const P: usize>(self, route: &RouteRecord<P>) -> Notices {
        let (previous, next) = match self {
            Self::Remote => return Notices::EMPTY,
            Self::LocalClose => (Some(Notice::Destroy), Some(Notice::Destroy)),
            Self::RelayIdle => (Some(Notice::BrokenUnknown), Some(Notice::BrokenUnknown)),
            Self::NeighborLost(Hop::Previous) => (None, Some(Notice::BrokenEdge(Hop::Previous))),
            Self::NeighborLost(Hop::Next) => (Some(Notice::BrokenEdge(Hop::Next)), None),
        };
        Notices([
            previous.filter(|_| route.prev.is_some()),
            next.filter(|_| route.next.is_some()),
        ])
    }
}

#[derive(Clone, Copy)]
pub(super) struct Notices([Option<Notice>; 2]);

impl Notices {
    pub(super) const EMPTY: Self = Self([None; 2]);

    pub(super) const fn is_empty(self) -> bool {
        self.0[0].is_none() && self.0[1].is_none()
    }

    pub(super) const fn for_hop(self, hop: Hop) -> Option<Notice> {
        self.0[hop as usize]
    }

    pub(super) fn first(self) -> Option<(Hop, Notice)> {
        Hop::BOTH
            .into_iter()
            .find_map(|hop| self.for_hop(hop).map(|notice| (hop, notice)))
    }

    pub(super) fn clear(&mut self, hop: Hop) {
        self.0[hop as usize] = None;
    }
}

#[derive(Clone, Copy)]
pub(super) enum Notice {
    Destroy,
    BrokenUnknown,
    BrokenEdge(Hop),
}

impl Notice {
    pub(super) const fn wire_len(self) -> usize {
        match self {
            Self::Destroy => CONNECTION_CONTROL_LEN,
            Self::BrokenUnknown | Self::BrokenEdge(_) => CONNECTION_BROKEN_LEN,
        }
    }

    pub(super) fn message<const P: usize>(
        self,
        local: [u8; 32],
        route: &RouteRecord<P>,
    ) -> Result<PeerMessage<'static>, Error> {
        let (peer1, peer2) = match self {
            Self::Destroy => {
                return Ok(PeerMessage::ConnectionDestroy {
                    reserved: 0,
                    connection: route.connection,
                });
            }
            Self::BrokenUnknown => ([0; 32], [0; 32]),
            Self::BrokenEdge(lost) => {
                let neighbor = lost.neighbor(route).ok_or(Error::StaleGeneration)?;
                (local, neighbor.peer)
            }
        };
        Ok(PeerMessage::ConnectionBroken {
            reserved: 0,
            connection: route.connection,
            peer1,
            peer2,
        })
    }
}
