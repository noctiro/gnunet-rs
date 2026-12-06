//! Epoch snapshots share the same order and capacity rules on both backings.

use crate::{
    ContactKey, Error, Hash, Slot,
    archive::ArchivedEpochs,
    epoch::EpochMutation,
    room_tables::EpochCell,
    slots::bounded::BoundedTable,
    state::{EpochRow, RoomRow},
    storage::RetainedBudget,
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{mem, num::NonZeroU64, ops::Range};
use gnunet_types::Error as Fault;

mod view;
pub(crate) use view::{CONTACT_BYTES, EpochParent, MemberSet};

/// One caller-owned cell for a contact generation in an epoch snapshot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct EpochMemberCell(ContactKey);

impl EpochMemberCell {
    /// An unused cell ready for room storage.
    pub const fn empty() -> Self {
        Self(ContactKey {
            index: usize::MAX,
            generation: NonZeroU64::MIN,
        })
    }

    pub(crate) const fn contact(self) -> ContactKey {
        self.0
    }
}

#[derive(Default)]
pub(crate) struct Snapshot(Members);

#[derive(Default)]
enum Members {
    #[default]
    Empty,
    #[cfg(feature = "alloc")]
    Owned(Vec<EpochMemberCell>),
    Fixed(Range<usize>),
}

impl Snapshot {
    #[cfg(feature = "alloc")]
    fn reserve_owned(limit: usize, budget: usize) -> Result<Vec<EpochMemberCell>, Error> {
        if MemberArena::required_bytes(limit)? > budget {
            return Err(Fault::Capacity.into());
        }
        let mut members = Vec::new();
        members
            .try_reserve_exact(limit)
            .map_err(|_| Fault::Capacity)?;
        if MemberArena::required_bytes(members.capacity())? > budget {
            return Err(Fault::Capacity.into());
        }
        Ok(members)
    }

    pub fn owned_bytes(&self) -> Result<usize, Error> {
        match &self.0 {
            #[cfg(feature = "alloc")]
            Members::Owned(members) => MemberArena::required_bytes(members.capacity()),
            Members::Empty | Members::Fixed(_) => Ok(0),
        }
    }

    fn cells<'a>(&'a self, fixed: &'a [EpochMemberCell]) -> &'a [EpochMemberCell] {
        match &self.0 {
            Members::Empty => &[],
            #[cfg(feature = "alloc")]
            Members::Owned(members) => members,
            Members::Fixed(span) => &fixed[span.clone()],
        }
    }

    #[cfg(all(test, feature = "alloc"))]
    pub fn from_contacts(contacts: impl IntoIterator<Item = ContactKey>) -> Self {
        Self(Members::Owned(
            contacts.into_iter().map(EpochMemberCell).collect(),
        ))
    }

    #[cfg(all(test, feature = "alloc"))]
    pub fn add_contact(&mut self, contact: ContactKey) {
        if let Members::Owned(members) = &mut self.0 {
            members.push(EpochMemberCell(contact));
        }
    }

    #[cfg(all(test, feature = "alloc"))]
    pub fn remove_contact(&mut self, contact: ContactKey) {
        if let Members::Owned(members) = &mut self.0 {
            members.retain(|member| member.contact() != contact);
        }
    }
}

#[cfg_attr(feature = "alloc", derive(Default))]
pub(crate) struct MemberArena<'id>(MemberStorage<'id>);

#[cfg_attr(feature = "alloc", derive(Default))]
enum MemberStorage<'id> {
    #[cfg(feature = "alloc")]
    #[default]
    Owned,
    Fixed(FixedMembers<'id>),
}

struct FixedMembers<'id> {
    cells: &'id mut [EpochMemberCell],
    used: usize,
}

impl FixedMembers<'_> {
    fn compact(&mut self, epochs: &mut BoundedTable<'_, EpochRow, EpochCell>) -> Result<(), Error> {
        let mut read = 0;
        let mut write = 0;
        while let Some(span) = epochs
            .iter_mut()
            .filter_map(|(_, epoch)| match &mut epoch.members.as_mut()?.0 {
                Members::Fixed(span) if span.start >= read => Some(span),
                _ => None,
            })
            .min_by_key(|span| span.start)
        {
            if span.start >= span.end || span.end > self.used {
                return Err(Fault::Conflict.into());
            }
            read = span.end;
            let end = write + span.len();
            self.cells.copy_within(span.clone(), write);
            *span = write..end;
            write = end;
        }
        self.cells[write..self.used].fill(EpochMemberCell::empty());
        self.used = write;
        Ok(())
    }
}

impl Drop for FixedMembers<'_> {
    fn drop(&mut self) {
        self.cells[..self.used].fill(EpochMemberCell::empty());
    }
}

/// Prepared membership is charged before either backing installs its snapshot.
pub(crate) struct PreparedSnapshot<'arena>(PreparedMembers<'arena>);

enum PreparedMembers<'arena> {
    Ready(Snapshot),
    Fixed(PendingMembers<'arena>),
}

impl PreparedSnapshot<'_> {
    pub fn bytes(&self) -> Result<usize, Error> {
        match &self.0 {
            PreparedMembers::Ready(snapshot) => snapshot.owned_bytes(),
            PreparedMembers::Fixed(_) => Ok(0),
        }
    }

    pub fn commit(self) -> Snapshot {
        match self.0 {
            PreparedMembers::Ready(snapshot) => snapshot,
            PreparedMembers::Fixed(pending) => pending.commit(),
        }
    }
}

/// A written arena tail. Dropping it clears the uncommitted cells.
struct PendingMembers<'arena> {
    used: &'arena mut usize,
    cells: &'arena mut [EpochMemberCell],
}

impl PendingMembers<'_> {
    pub fn commit(mut self) -> Snapshot {
        let start = *self.used;
        let end = start + mem::take(&mut self.cells).len();
        *self.used = end;
        Snapshot(Members::Fixed(start..end))
    }
}

impl Drop for PendingMembers<'_> {
    fn drop(&mut self) {
        self.cells.fill(EpochMemberCell::empty());
    }
}

impl<'id> MemberArena<'id> {
    pub fn fixed(cells: &'id mut [EpochMemberCell]) -> Self {
        Self(MemberStorage::Fixed(FixedMembers { cells, used: 0 }))
    }

    pub fn into_fixed(self) -> Option<&'id mut [EpochMemberCell]> {
        match self.0 {
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => None,
            MemberStorage::Fixed(mut fixed) => {
                fixed.cells[..fixed.used].fill(EpochMemberCell::empty());
                fixed.used = 0;
                Some(mem::take(&mut fixed.cells))
            }
        }
    }

    pub fn required_bytes(count: usize) -> Result<usize, Error> {
        count
            .checked_mul(mem::size_of::<EpochMemberCell>())
            .ok_or_else(|| Fault::Overflow.into())
    }

    pub fn bytes(&self) -> Result<usize, Error> {
        match &self.0 {
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => Ok(0),
            MemberStorage::Fixed(fixed) => Self::required_bytes(fixed.cells.len()),
        }
    }

    fn committed(&self) -> &[EpochMemberCell] {
        match &self.0 {
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => &[],
            MemberStorage::Fixed(fixed) => &fixed.cells[..fixed.used],
        }
    }

    pub fn cells<'a>(&'a self, snapshot: &'a Snapshot) -> &'a [EpochMemberCell] {
        snapshot.cells(self.committed())
    }

    pub(crate) fn compact(
        &mut self,
        epochs: &mut BoundedTable<'_, EpochRow, EpochCell>,
    ) -> Result<(), Error> {
        match &mut self.0 {
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => Ok(()),
            MemberStorage::Fixed(fixed) => fixed.compact(epochs),
        }
    }

    pub fn restore(
        &mut self,
        count: usize,
        limit: usize,
        budget: usize,
        mut read: impl FnMut() -> Result<ContactKey, Error>,
    ) -> Result<Snapshot, Error> {
        if count > limit {
            return Err(Fault::Capacity.into());
        }
        if count == 0 {
            return Ok(Snapshot::default());
        }
        #[cfg(not(feature = "alloc"))]
        let _ = budget;
        match &mut self.0 {
            MemberStorage::Fixed(fixed) => {
                let start = fixed.used;
                let end = start.checked_add(count).ok_or(Fault::Overflow)?;
                let output = fixed.cells.get_mut(start..end).ok_or(Fault::Capacity)?;
                let result = (0..count).try_for_each(|index| {
                    let next = EpochMemberCell(read()?);
                    if output[..index].contains(&next) {
                        return Err(Error::from(Fault::Malformed));
                    }
                    output[index] = next;
                    Ok(())
                });
                if let Err(error) = result {
                    output.fill(EpochMemberCell::empty());
                    return Err(error);
                }
                fixed.used = end;
                Ok(Snapshot(Members::Fixed(start..end)))
            }
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => {
                let mut output = Snapshot::reserve_owned(count, budget)?;
                for _ in 0..count {
                    let next = EpochMemberCell(read()?);
                    if output.contains(&next) {
                        return Err(Fault::Malformed.into());
                    }
                    output.push(next);
                }
                Ok(Snapshot(Members::Owned(output)))
            }
        }
    }

    pub(crate) fn prepare(
        &mut self,
        parents: [EpochParent<'_>; 2],
        mutation: EpochMutation,
        limit: usize,
        budget: usize,
    ) -> Result<PreparedSnapshot<'_>, Error> {
        #[cfg(not(feature = "alloc"))]
        let _ = budget;
        let prepared = match &mut self.0 {
            MemberStorage::Fixed(fixed) => {
                let start = fixed.used;
                let (previous, remaining) = fixed.cells.split_at_mut(start);
                let plan = Plan::new(parents, previous, mutation, limit)?;
                let output = remaining.get_mut(..plan.size).ok_or(Fault::Capacity)?;
                for (cell, member) in output.iter_mut().zip(plan.contacts()) {
                    *cell = member;
                }
                if output.is_empty() {
                    PreparedMembers::Ready(Snapshot::default())
                } else {
                    PreparedMembers::Fixed(PendingMembers {
                        used: &mut fixed.used,
                        cells: output,
                    })
                }
            }
            #[cfg(feature = "alloc")]
            MemberStorage::Owned => {
                let plan = Plan::new(parents, &[], mutation, limit)?;
                if plan.size == 0 {
                    PreparedMembers::Ready(Snapshot::default())
                } else {
                    let mut output = Snapshot::reserve_owned(plan.size, budget)?;
                    output.extend(plan.contacts());
                    PreparedMembers::Ready(Snapshot(Members::Owned(output)))
                }
            }
        };
        Ok(PreparedSnapshot(prepared))
    }
}

#[derive(Clone, Copy)]
struct Plan<'a> {
    first: MemberSet<'a>,
    second: MemberSet<'a>,
    added: Option<EpochMemberCell>,
    removed: Option<EpochMemberCell>,
    size: usize,
}

impl<'a> Plan<'a> {
    fn new(
        parents: [EpochParent<'a>; 2],
        fixed: &'a [EpochMemberCell],
        mutation: EpochMutation,
        limit: usize,
    ) -> Result<Self, Error> {
        let [first, second] = parents.map(|parent| parent.members(fixed));
        let contains = |contact| first.contains(contact) || second.contains(contact);
        let (added, removed) = match mutation {
            EpochMutation::Join(contact) if !contains(EpochMemberCell(contact)) => {
                (Some(EpochMemberCell(contact)), None)
            }
            EpochMutation::Leave(contact) if contains(EpochMemberCell(contact)) => {
                (None, Some(EpochMemberCell(contact)))
            }
            _ => (None, None),
        };
        let inherited = second
            .cells()
            .filter(|member| !first.contains(*member))
            .count();
        let before_leave = first
            .len()
            .checked_add(inherited)
            .and_then(|len| len.checked_add(usize::from(added.is_some())))
            .ok_or(Fault::Overflow)?;
        if before_leave > limit {
            return Err(Fault::Capacity.into());
        }
        Ok(Self {
            first,
            second,
            added,
            removed,
            size: before_leave - usize::from(removed.is_some()),
        })
    }

    fn contacts(self) -> impl Iterator<Item = EpochMemberCell> + 'a {
        self.first
            .cells()
            .chain(
                self.second
                    .cells()
                    .filter(move |m| !self.first.contains(*m)),
            )
            .chain(self.added)
            .filter(move |m| Some(*m) != self.removed)
    }
}

impl BoundedTable<'_, EpochRow, EpochCell> {
    pub(crate) fn find_hash(&self, hash: &Hash) -> Option<Slot> {
        self.iter()
            .find_map(|(at, epoch)| (epoch.hash == *hash).then_some(at))
    }

    pub(crate) fn completed_parents<'a>(
        &'a self,
        parents: [Hash; 2],
        archived: ArchivedEpochs<'a>,
    ) -> Result<[EpochParent<'a>; 2], Error> {
        let [first, second] = parents;
        Ok([
            self.member_parent(&first, archived)?,
            self.member_parent(&second, archived)?,
        ])
    }

    pub(crate) fn member_parent<'a>(
        &'a self,
        hash: &Hash,
        archived: ArchivedEpochs<'a>,
    ) -> Result<EpochParent<'a>, Error> {
        if *hash == [0; 64] {
            return Ok(EpochParent::Root);
        }
        if let Some(at) = self.find_hash(hash) {
            let snapshot = self.get(at)?.members.as_ref().ok_or(Fault::NotReady)?;
            return Ok(EpochParent::Working(snapshot));
        }
        Ok(EpochParent::Committed(
            archived.find(hash)?.ok_or(Fault::NotReady)?.members,
        ))
    }

    pub(crate) fn next_completable(
        &self,
        archived: ArchivedEpochs<'_>,
    ) -> Result<Option<Slot>, Error> {
        for (slot, epoch) in self.iter().filter(|(_, epoch)| !epoch.is_complete()) {
            match self.completed_parents(epoch.parents, archived) {
                Ok(_) => return Ok(Some(slot)),
                Err(Error::Protocol(Fault::NotReady)) => (),
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }
}

impl RoomRow<'_> {
    pub fn complete_epoch_members(
        &mut self,
        slot: Slot,
        limit: usize,
        budget: &mut RetainedBudget<'_>,
        archived: ArchivedEpochs<'_>,
    ) -> Result<(), Error> {
        let epoch = self.epochs.get(slot)?;
        if epoch.is_complete() {
            return Err(Fault::Conflict.into());
        }
        let snapshot = self.member_arena.prepare(
            self.epochs.completed_parents(epoch.parents, archived)?,
            epoch.mutation,
            limit,
            budget.remaining(),
        )?;
        let epoch = self.epochs.get_mut(slot)?;
        budget.charge(snapshot.bytes()?)?;
        epoch.members = Some(snapshot.commit());
        Ok(())
    }

    pub(crate) fn completed_member_set<'a>(
        &'a self,
        hash: &Hash,
        archived: ArchivedEpochs<'a>,
    ) -> Result<MemberSet<'a>, Error> {
        Ok(self
            .epochs
            .member_parent(hash, archived)?
            .members(self.member_arena.committed()))
    }

    pub(crate) fn validate_epoch_members(
        &self,
        parents: [Hash; 2],
        mutation: EpochMutation,
        members: MemberSet<'_>,
        limit: usize,
        archived: ArchivedEpochs<'_>,
    ) -> Result<(), Error> {
        let parents = self
            .epochs
            .completed_parents(parents, archived)
            .map_err(|_| Fault::Malformed)?;
        let plan = Plan::new(parents, self.member_arena.committed(), mutation, limit)?;
        if members.len() != plan.size || !plan.contacts().eq(members.cells()) {
            return Err(Fault::Authentication.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_epoch_does_not_consume_members_needed_by_a_later_snapshot() -> Result<(), Error> {
        let mut cells = [EpochMemberCell::empty(); 4];
        let mut arena = MemberArena::fixed(&mut cells);
        let a = ContactKey {
            index: 0,
            generation: NonZeroU64::MIN,
        };
        let b = ContactKey {
            index: 0,
            generation: NonZeroU64::MIN.saturating_add(1),
        };
        let c = ContactKey {
            index: 1,
            generation: NonZeroU64::MIN,
        };
        let first = arena.restore(1, 2, 0, || Ok(a))?;
        let mut input = [b, a].into_iter();
        let second = arena.restore(2, 2, 0, || input.next().ok_or(Fault::Conflict.into()))?;
        assert!(matches!(
            arena.prepare(
                [EpochParent::Working(&first), EpochParent::Working(&second)],
                EpochMutation::Merge,
                2,
                0,
            ),
            Err(Error::Protocol(Fault::Capacity))
        ));
        // The union was within the session limit, but there was only one
        // free cell. A LEAVE shrinks the result enough for that same space.
        let pending = arena
            .prepare(
                [EpochParent::Working(&first), EpochParent::Working(&second)],
                EpochMutation::Leave(b),
                2,
                0,
            )?
            .commit();
        assert!(
            arena
                .cells(&pending)
                .iter()
                .map(|member| member.contact())
                .eq([a])
        );
        assert!(
            arena
                .cells(&second)
                .iter()
                .map(|member| member.contact())
                .eq([b, a])
        );
        let cells = arena.into_fixed().ok_or(Fault::Conflict)?;
        assert!(
            cells
                .iter()
                .all(|member| *member == EpochMemberCell::empty())
        );
        let mut reused = MemberArena::fixed(cells);
        let root = reused
            .prepare([EpochParent::Root; 2], EpochMutation::Join(c), 2, 0)?
            .commit();
        assert!(
            reused
                .cells(&root)
                .iter()
                .map(|member| member.contact())
                .eq([c])
        );
        Ok(())
    }
}
