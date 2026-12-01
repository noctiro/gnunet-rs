//! Fixed frame storage and an allocation-free index of each route's frames.

use super::{
    NeighborRef,
    links::{self, FrameIndex, Links},
    routes::Routes,
};
use crate::payload::Payload;
use core::num::{NonZeroU64, NonZeroUsize};

/// Priority class for the enclosing real CORE port, not an added wire field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Actual connection control, including CREATE and failure notices.
    Control,
    /// Actual KX/KX_AUTH, requiring control-priority CORE handling.
    KeyExchange,
    /// Original encrypted tunnel packet.
    Encrypted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FrameType {
    Create,
    Ack,
    Notice,
    Payload(Kind),
}

impl FrameType {
    pub(super) const fn encrypted(self) -> bool {
        matches!(self, Self::Payload(Kind::Encrypted))
    }
}

/// Terminal original-frame physical outcome, without remote delivery assertions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Whole original frame actually written by its actual CORE owner.
    Written,
    /// Original frame physically retired before any exposure.
    Unsent,
    /// Original frame retired after exposure without a full-write fact.
    Unknown,
}

#[derive(Clone, Copy)]
pub(super) struct Terminal {
    pub(super) attempt: Option<NonZeroU64>,
    pub(super) outcome: Outcome,
}

impl Terminal {
    pub(super) const UNSENT: Self = Self {
        attempt: None,
        outcome: Outcome::Unsent,
    };

    pub(super) const fn exposed(self) -> bool {
        !matches!(self.outcome, Outcome::Unsent)
    }
}

#[derive(Clone, Copy)]
pub(super) enum FrameState {
    Queued,
    Active {
        serial: NonZeroU64,
        exposed: bool,
        cancel_create: bool,
    },
    Complete(Terminal),
}

impl FrameState {
    pub(super) const fn interrupted_attempt(self) -> Option<Terminal> {
        match self {
            Self::Active {
                serial, exposed, ..
            } => Some(Terminal {
                attempt: Some(serial),
                outcome: if exposed {
                    Outcome::Unknown
                } else {
                    Outcome::Unsent
                },
            }),
            Self::Queued | Self::Complete(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RouteIndex(NonZeroUsize);

impl RouteIndex {
    pub(super) const fn new(slot: usize) -> Self {
        // Slot indices come from slices of non-zero-sized records.
        Self(NonZeroUsize::MIN.saturating_add(slot))
    }

    pub(super) const fn slot(self) -> usize {
        self.0.get() - 1
    }
}

#[derive(Clone, Copy)]
pub(super) struct FrameRecord {
    pub(super) serial: u64,
    pub(super) target: NeighborRef,
    // A route with a retained frame cannot be reused, even after settlement.
    pub(super) route: Option<RouteIndex>,
    pub(super) kind: FrameType,
    pub(super) state: FrameState,
}

impl FrameRecord {
    pub(super) fn finish<const P: usize>(
        &mut self,
        routes: &mut Routes<'_, P>,
        terminal: Terminal,
    ) {
        debug_assert!(!matches!(self.state, FrameState::Complete(_)));
        if let Some(route) = self.route {
            let index = &mut routes[route.slot()].frames;
            debug_assert!(index.pending != 0);
            index.pending -= 1;
        }
        self.state = FrameState::Complete(terminal);
    }
}

/// A slot for an exact encoded frame retained through its original outcome.
pub struct FrameSlot<'bytes> {
    pub(super) bytes: Payload<'bytes>,
    pub(super) record: Option<FrameRecord>,
    route_links: Links,
    queue_links: Links,
}

impl<'bytes> FrameSlot<'bytes> {
    /// Wrap empty fixed original-frame storage.
    #[must_use]
    pub const fn new(bytes: &'bytes mut [u8]) -> Self {
        Self {
            bytes: Payload::borrowed(bytes),
            record: None,
            route_links: Links::EMPTY,
            queue_links: Links::EMPTY,
        }
    }

    /// Allocate storage for an admitted wire frame until the slot is released.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(limit: usize) -> Self {
        Self {
            bytes: Payload::lazy(limit),
            record: None,
            route_links: Links::EMPTY,
            queue_links: Links::EMPTY,
        }
    }

    pub(super) const fn next_on_route(&self) -> Option<FrameIndex> {
        self.route_links.next
    }

    // Vacancies, neighbor queues, active cancellation requests and completions
    // are mutually exclusive uses of these links.
    pub(super) fn queue_links(&mut self) -> &mut Links {
        &mut self.queue_links
    }

    pub(super) const fn next_vacancy(&self) -> Option<FrameIndex> {
        self.queue_links.next
    }
}

/// All frames pin the original route until released. Only queued and active
/// frames block new payload output on that route.
#[derive(Clone, Copy)]
pub(super) struct RouteFrames {
    first: Option<FrameIndex>,
    // Each pending frame occupies a distinct slot in the u32-bounded frame pool.
    pending: u32,
}

impl RouteFrames {
    pub(super) const EMPTY: Self = Self {
        first: None,
        pending: 0,
    };

    pub(super) const fn first(&self) -> Option<FrameIndex> {
        self.first
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    pub(super) const fn has_pending(&self) -> bool {
        self.pending != 0
    }

    pub(super) fn push(&mut self, frames: &mut [FrameSlot<'_>], index: FrameIndex) {
        links::insert(
            frames,
            index,
            Links {
                previous: None,
                next: self.first,
            },
            |frame| &mut frame.route_links,
        );
        self.first = Some(index);
        self.pending += 1;
    }

    pub(super) fn unlink(&mut self, frames: &mut [FrameSlot<'_>], index: FrameIndex) {
        let Links { previous, next } = links::remove(frames, index, |frame| &mut frame.route_links);
        if previous.is_none() {
            debug_assert_eq!(self.first, Some(index));
            self.first = next;
        }
        debug_assert!(self.first.is_some() || self.pending == 0);
    }
}
