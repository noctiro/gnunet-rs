//! The lifetime of each application send credit and its original work.

use super::payloads::SourceSlot;
use core::num::NonZeroU64;

pub(super) const MAX_WINDOW: u8 = 4;
pub(super) type Work = NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Index(u8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ticket {
    pub(super) index: Index,
    pub(super) work: Work,
}

#[derive(Clone, Copy)]
pub(super) struct Queued {
    pub(super) slot: SourceSlot,
    pub(super) work: Work,
    pub(super) priority: u32,
}

#[derive(Clone, Copy, Default)]
pub(super) enum Tx {
    #[default]
    Vacant,
    Preparing(SourceSlot),
    Granted(SourceSlot),
    Queued(Queued),
    LoopWriting(Work),
    PeerAdmitted {
        work: Work,
        send: u64,
    },
}

impl Tx {
    pub(super) fn source(self) -> Option<SourceSlot> {
        match self {
            Self::Preparing(slot) | Self::Granted(slot) | Self::Queued(Queued { slot, .. }) => {
                Some(slot)
            }
            _ => None,
        }
    }

    fn accepted(self) -> bool {
        matches!(
            self,
            Self::Queued(_) | Self::LoopWriting(_) | Self::PeerAdmitted { .. }
        )
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Window([Tx; MAX_WINDOW as usize]);

impl Window {
    fn entries(&self) -> impl Iterator<Item = (Index, Tx)> + '_ {
        self.0
            .iter()
            .copied()
            .enumerate()
            .map(|(index, tx)| (Index(index as u8), tx))
    }

    pub(super) fn at(&self, index: Index) -> Tx {
        self.0[usize::from(index.0)]
    }

    pub(super) fn replace(&mut self, index: Index, tx: Tx) -> Tx {
        core::mem::replace(&mut self.0[usize::from(index.0)], tx)
    }

    pub(super) fn vacant(&self, limit: u8) -> Option<Index> {
        self.entries()
            .take(usize::from(limit))
            .find_map(|(index, tx)| matches!(tx, Tx::Vacant).then_some(index))
    }

    pub(super) fn granted(&self) -> Option<(Index, SourceSlot)> {
        self.entries().find_map(|(index, tx)| match tx {
            Tx::Granted(slot) => Some((index, slot)),
            _ => None,
        })
    }

    pub(super) fn allowance(&self) -> u8 {
        self.entries()
            .filter(|(_, tx)| matches!(tx, Tx::Granted(_)))
            .count() as u8
    }

    pub(super) fn queued(&self, ticket: Ticket) -> Option<Queued> {
        match self.at(ticket.index) {
            Tx::Queued(queued) if queued.work == ticket.work => Some(queued),
            _ => None,
        }
    }

    pub(super) fn head(&self) -> Option<(Ticket, Queued)> {
        self.entries()
            .filter_map(|(index, tx)| match tx {
                Tx::Queued(queued) => Some((
                    Ticket {
                        index,
                        work: queued.work,
                    },
                    queued,
                )),
                _ => None,
            })
            .min_by_key(|(ticket, _)| ticket.work)
    }

    pub(super) fn has_queued(&self) -> bool {
        self.0.iter().any(|slot| matches!(slot, Tx::Queued(_)))
    }

    pub(super) fn accepted(&self) -> bool {
        self.0.iter().copied().any(Tx::accepted)
    }

    pub(super) fn sources(&self) -> impl Iterator<Item = SourceSlot> + '_ {
        self.0.iter().copied().filter_map(Tx::source)
    }

    pub(super) fn funded(&self) -> bool {
        self.sources().next().is_some()
    }

    pub(super) fn unused_credits(&self) -> impl Iterator<Item = Index> + '_ {
        self.entries().filter_map(|(index, tx)| {
            matches!(tx, Tx::Preparing(_) | Tx::Granted(_)).then_some(index)
        })
    }
}
