//! Original roster order, bounded admission and borrowed peer lookup.

use crate::{Error, Limits, Participant, Progress, Subgroup};
use alloc::vec::Vec;
use core::cmp::Ordering;

/// Storage for an original roster and the index built during admission.
pub struct RosterBuilder {
    members: Vec<Participant>,
    order: Vec<u16>,
    count: usize,
    limits: Limits,
}

impl RosterBuilder {
    /// Minimum backing bytes for this many rows and their positions.
    pub fn storage_bytes(count: usize) -> Result<usize, Error> {
        count
            .checked_mul(size_of::<Participant>() + size_of::<u16>())
            .ok_or(Error::Overflow)
    }

    /// Reserve both allocations before accepting any members.
    pub fn with_capacity(count: usize, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        Self::check_count(count, limits)?;
        Self::bytes(limits, count, count)?;
        let mut members = Vec::new();
        members
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        Self::with_members(members, count, limits)
    }

    fn with_members(
        members: Vec<Participant>,
        count: usize,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::bytes(limits, members.capacity(), count)?;
        let mut order = Vec::new();
        order
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        Self::bytes(limits, members.capacity(), order.capacity())?;
        Ok(Self {
            members,
            order,
            count,
            limits,
        })
    }

    fn check_count(count: usize, limits: Limits) -> Result<(), Error> {
        if count == 0 || count > limits.participants {
            return Err(Error::Roster);
        }
        Ok(())
    }

    fn bytes(
        limits: Limits,
        member_capacity: usize,
        order_capacity: usize,
    ) -> Result<usize, Error> {
        limits.bytes::<u16>(
            order_capacity,
            limits.bytes::<Participant>(member_capacity, 0)?,
        )
    }

    /// Append an original row without growing either allocation.
    pub fn push(&mut self, member: Participant) -> Result<(), Error> {
        if self.members.len() == self.count {
            return Err(Error::Capacity);
        }
        self.members.push(member);
        Ok(())
    }

    /// Actual capacity charged for both original rows and peer positions.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        Self::bytes(self.limits, self.members.capacity(), self.order.capacity())
    }

    /// Adopt all reserved original rows and begin bounded uniqueness checks.
    pub fn check(self, threshold: usize, public_key: Subgroup) -> Result<RosterCheck, Error> {
        if self.members.len() != self.count || threshold == 0 || threshold > self.count {
            return Err(Error::Roster);
        }
        Ok(RosterCheck {
            roster: Some(Roster {
                members: self.members,
                order: self.order,
                threshold,
                public_key,
                limits: self.limits,
            }),
            phase: Phase::Positions,
        })
    }
}

/// Checked original qualified roster, threshold and aggregate key.
/// This records the caller's completed DKG decision; it is not DKG itself.
pub struct Roster {
    members: Vec<Participant>,
    order: Vec<u16>,
    threshold: usize,
    public_key: Subgroup,
    limits: Limits,
}

impl Roster {
    /// Adopt an existing original snapshot and begin bounded uniqueness checks.
    pub fn check(
        members: Vec<Participant>,
        threshold: usize,
        public_key: Subgroup,
        limits: Limits,
    ) -> Result<RosterCheck, Error> {
        limits.validate()?;
        let count = members.len();
        RosterBuilder::check_count(count, limits)?;
        if threshold == 0 || threshold > count {
            return Err(Error::Roster);
        }
        RosterBuilder::with_members(members, count, limits)?.check(threshold, public_key)
    }

    /// Original required number of distinct valid partial decryptions.
    #[must_use]
    pub const fn threshold(&self) -> usize {
        self.threshold
    }

    /// Original qualified count, independent of the original polynomial indices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether the original roster contains no members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Original aggregate public key.
    #[must_use]
    pub const fn public_key(&self) -> Subgroup {
        self.public_key
    }

    /// Original qualified member at its retained array position.
    #[must_use]
    pub fn get(&self, position: usize) -> Option<Participant> {
        self.members.get(position).copied()
    }

    /// Borrow the member and its original roster position by exact peer identity.
    #[must_use]
    pub fn find(&self, peer: &[u8; 32]) -> Option<(usize, &Participant)> {
        let rank = self
            .order
            .binary_search_by(|&position| self.members[usize::from(position)].peer.cmp(peer))
            .ok()?;
        let position = usize::from(self.order[rank]);
        Some((position, &self.members[position]))
    }

    /// Borrow the checked peers in their original roster order.
    pub fn peers(&self) -> impl ExactSizeIterator<Item = &[u8; 32]> {
        self.members.iter().map(|member| &member.peer)
    }

    /// Actual capacity charged for both original rows and peer positions.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        RosterBuilder::bytes(self.limits, self.members.capacity(), self.order.capacity())
    }
}

#[derive(Clone, Copy)]
enum Column {
    Index,
    Peer,
}

impl Column {
    fn compare(self, members: &[Participant], a: u16, b: u16) -> Ordering {
        let a = &members[usize::from(a)];
        let b = &members[usize::from(b)];
        match self {
            Self::Index => a.original_index.cmp(&b.original_index),
            Self::Peer => a.peer.cmp(&b.peer),
        }
    }
}

// One step builds or extracts a heap root, or inspects a single sift node.
// Only narrow positions move; the signed member rows stay in original order.
struct Sort {
    next_root: usize,
    end: usize,
    sift: Option<usize>,
}

impl Sort {
    fn new(len: usize) -> Self {
        Self {
            next_root: len / 2,
            end: len,
            sift: None,
        }
    }

    fn step(&mut self, positions: &mut [u16], compare: impl Fn(u16, u16) -> Ordering) -> bool {
        if let Some(root) = self.sift {
            let left = root * 2 + 1;
            self.sift = None;
            if left < self.end {
                let right = left + 1;
                let child =
                    if right < self.end && compare(positions[left], positions[right]).is_lt() {
                        right
                    } else {
                        left
                    };
                if compare(positions[root], positions[child]).is_lt() {
                    positions.swap(root, child);
                    self.sift = Some(child);
                }
            }
        } else if self.next_root > 0 {
            self.next_root -= 1;
            self.sift = Some(self.next_root);
        } else if self.end > 1 {
            self.end -= 1;
            positions.swap(0, self.end);
            self.sift = Some(0);
        } else {
            return true;
        }
        false
    }
}

enum Phase {
    Positions,
    Sort(Column, Sort),
    Unique(Column, usize),
    Ready,
    Failed(Error),
    Taken,
}

/// Cooperative uniqueness checks for the original peer and polynomial columns.
pub struct RosterCheck {
    roster: Option<Roster>,
    phase: Phase,
}

impl RosterCheck {
    fn step(&mut self) -> Result<(), Error> {
        let roster = self.roster.as_mut().ok_or(Error::NotReady)?;
        let len = roster.members.len();
        match &mut self.phase {
            Phase::Positions if roster.order.len() < len => {
                roster
                    .order
                    .push(u16::try_from(roster.order.len()).map_err(|_| Error::Roster)?);
            }
            Phase::Positions => self.phase = Phase::Sort(Column::Index, Sort::new(len)),
            Phase::Sort(column, sort) => {
                if sort.step(&mut roster.order, |a, b| {
                    column.compare(&roster.members, a, b)
                }) {
                    self.phase = Phase::Unique(*column, 1);
                }
            }
            Phase::Unique(column, at) if *at < len => {
                if column
                    .compare(&roster.members, roster.order[*at - 1], roster.order[*at])
                    .is_eq()
                {
                    return Err(Error::Roster);
                }
                *at += 1;
            }
            Phase::Unique(Column::Index, _) => {
                self.phase = Phase::Sort(Column::Peer, Sort::new(len))
            }
            Phase::Unique(Column::Peer, _) => self.phase = Phase::Ready,
            Phase::Ready | Phase::Failed(_) | Phase::Taken => return Err(Error::NotReady),
        }
        Ok(())
    }

    /// Advance at most `units` bounded index steps without allocating.
    pub fn advance(&mut self, units: u16) -> Result<Progress, Error> {
        match self.phase {
            Phase::Failed(error) => return Err(error),
            Phase::Taken => return Err(Error::Finished),
            Phase::Ready => return Ok(Progress::Ready),
            _ => {}
        }
        let roster = self.roster.as_ref().ok_or(Error::NotReady)?;
        let count = roster
            .limits
            .units(units)
            .map_err(|error| self.fail(error))?;
        for _ in 0..count {
            self.step().map_err(|error| self.fail(error))?;
            if matches!(self.phase, Phase::Ready) {
                return Ok(Progress::Ready);
            }
        }
        Ok(Progress::Advanced)
    }

    fn fail(&mut self, error: Error) -> Error {
        if let Phase::Failed(original) = self.phase {
            return original;
        }
        self.phase = Phase::Failed(error);
        self.roster = None;
        error
    }

    /// Consume the actual unique original snapshot once.
    pub fn take_result(&mut self) -> Result<Roster, Error> {
        match self.phase {
            Phase::Failed(error) => Err(error),
            Phase::Taken => Err(Error::Finished),
            Phase::Ready => {
                self.phase = Phase::Taken;
                self.roster.take().ok_or(Error::NotReady)
            }
            _ => Err(Error::NotReady),
        }
    }

    /// Cancel admission without accepting a partial snapshot.
    pub fn cancel(&mut self) {
        if !matches!(self.phase, Phase::Taken) {
            self.fail(Error::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests;
