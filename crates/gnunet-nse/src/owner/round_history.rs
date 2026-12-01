//! Round snapshots and their derived estimate, updated together.

use super::{Activation, Fields, Identity};
use crate::history::{Distribution, HISTORY_SIZE, PeerFloor, Summary};

#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub(super) frame: Fields,
    pub(super) local_unsigned: bool,
}

impl Entry {
    // Unsigned local frames remain placeholders until their original proof qualifies.
    pub(super) fn qualified(&self, identity: Identity<'_>) -> bool {
        !self.local_unsigned
            || (self.frame.origin == identity.key
                && identity.proof.confirmed() == Some(self.frame.proof))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum RecentRound {
    Current,
    Previous,
}

impl RecentRound {
    const fn offset(self) -> usize {
        match self {
            Self::Current => 0,
            Self::Previous => 1,
        }
    }
}

pub(super) struct RoundHistory {
    entries: [Option<Entry>; HISTORY_SIZE],
    newest: usize,
    count: usize,
    distribution: Distribution,
    diameter: u32,
}

impl RoundHistory {
    pub(super) const fn new() -> Self {
        Self {
            entries: [None; HISTORY_SIZE],
            newest: HISTORY_SIZE - 1,
            count: 0,
            distribution: Distribution::EMPTY,
            diameter: 0,
        }
    }

    const fn slot(&self, offset: usize) -> usize {
        (self.newest + HISTORY_SIZE - offset) % HISTORY_SIZE
    }

    pub(super) fn get(&self, round: RecentRound) -> Option<Entry> {
        self.entries[self.slot(round.offset())]
    }

    pub(super) const fn diameter(&self) -> u32 {
        self.diameter
    }

    pub(super) const fn mean(&self) -> f64 {
        self.distribution.mean
    }

    pub(super) fn summary(&self, floor: PeerFloor) -> Summary {
        self.distribution.estimate(floor)
    }

    pub(super) fn start(
        &mut self,
        identity: Identity<'_>,
        current: Entry,
        previous: Option<Entry>,
    ) {
        *self = Self::new();
        self.entries[self.newest] = Some(current);
        self.entries[self.slot(RecentRound::Previous.offset())] = previous;
        self.count = usize::from(identity.proof.confirmed().is_some());
        self.recompute(Some(identity));
    }

    pub(super) fn advance(&mut self, identity: Identity<'_>, entry: Entry) {
        self.newest = (self.newest + 1) % HISTORY_SIZE;
        self.count = (self.count + 1).min(HISTORY_SIZE);
        self.entries[self.newest] = Some(entry);
        self.recompute(Some(identity));
    }

    pub(super) fn accept(&mut self, identity: Identity<'_>, round: RecentRound, frame: Fields) {
        let offset = round.offset();
        self.entries[self.slot(offset)] = Some(Entry {
            frame,
            local_unsigned: false,
        });
        if identity.activation == Activation::Durable {
            self.count = self.count.max(offset + 1);
        }
        self.recompute(Some(identity));
    }

    pub(super) fn confirm(&mut self, identity: Identity<'_>, local: Entry) {
        // Keep accepted remote frames and the independent snapshots held by output leases.
        for entry in self.entries.iter_mut().flatten() {
            if entry.local_unsigned && entry.frame.origin == identity.key {
                entry.frame.proof = local.frame.proof;
                entry.frame.signature = [0; 64];
            }
        }
        if local.qualified(identity)
            && self.entries[self.newest]
                .as_ref()
                .filter(|entry| entry.qualified(identity))
                .is_none_or(|entry| local.frame.matching_bits > entry.frame.matching_bits)
        {
            self.entries[self.newest] = Some(local);
        }
        self.count = self.count.max(1);
        self.recompute(Some(identity));
    }

    pub(super) fn detach_identity(&mut self) {
        self.recompute(None);
    }

    fn recompute(&mut self, identity: Option<Identity<'_>>) {
        let durable = identity.filter(|identity| identity.activation == Activation::Durable);
        let mut scores = [0; HISTORY_SIZE];
        let mut count = 0;
        for offset in 0..self.count {
            let entry = self.entries[self.slot(offset)].as_ref();
            // Compact durable samples before assigning weights. The raw profile
            // still counts empty rounds as zero, as in the reference history.
            if durable.is_some_and(|identity| entry.is_none_or(|entry| !entry.qualified(identity)))
            {
                continue;
            }
            scores[count] = entry.map_or(0, |entry| entry.frame.matching_bits);
            count += 1;
        }
        self.distribution = Distribution::of(&scores[..count]);
        self.diameter = self
            .entries
            .iter()
            .flatten()
            .map(|entry| entry.frame.hops)
            .max()
            .unwrap_or(0);
    }
}
