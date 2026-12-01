//! Actual immutable membership epochs, tentative versus MAC-checked group
//! confirmations, bound key operations and safe successor-key invalidation.
#[cfg(feature = "alloc")]
use crate::slots::Slots;
use crate::{
    archive::{ArchivedEpochs, CommittedRoomHistory},
    engine::Core,
    slots::bounded::{BoundedTable, SlotAdmission},
    state::*,
    storage::RetainedBudget,
    *,
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error as Fault;
use wire::body::Body;
#[cfg(feature = "alloc")]
use wire::{envelope::Kind, message::Message, profile::Endian};
#[cfg(feature = "alloc")]
mod authorization;
#[cfg(feature = "alloc")]
mod client;
#[cfg(feature = "alloc")]
pub(crate) mod derivation;
#[cfg(feature = "alloc")]
mod group;
#[cfg(feature = "alloc")]
mod group_keys;
pub(crate) mod members;
#[cfg(feature = "alloc")]
pub(crate) use group::GroupProposalBinding;
#[cfg(feature = "alloc")]
pub(crate) const GROUP_PROPOSAL_RETRY_MICROS: u64 = 60_000_000;
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum EpochMutation {
    Join(ContactKey),
    Leave(ContactKey),
    Merge,
}

pub(crate) struct EpochDraft {
    hash: Hash,
    parents: [Hash; 2],
    mutation: EpochMutation,
}

pub(crate) struct EpochAdmission<'room, 'id> {
    row: EpochRow,
    slot: SlotAdmission<'room, 'id, EpochRow, EpochCell>,
    members: Option<members::PreparedSnapshot<'room>>,
    bytes: usize,
}

impl EpochAdmission<'_, '_> {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn insert(self) -> Slot {
        let mut row = self.row;
        row.members = self.members.map(members::PreparedSnapshot::commit);
        self.slot.insert(row)
    }
}

impl EpochDraft {
    pub fn stage<'room, 'id>(
        self,
        epochs: &'room mut BoundedTable<'id, EpochRow, EpochCell>,
        arena: &'room mut members::MemberArena<'id>,
        mode: Mode,
        limits: Limits,
        budget: usize,
        archived: ArchivedEpochs<'_>,
    ) -> Result<EpochAdmission<'room, 'id>, Error> {
        let Self {
            hash,
            parents,
            mutation,
        } = self;
        let minimum = epochs.minimum_slot_bytes()?;
        let row_budget = budget.checked_sub(minimum).ok_or(Fault::Capacity)?;
        #[cfg(feature = "alloc")]
        let (groups, nonces, members_budget) =
            client::prepare_epoch_keys(mode, limits, row_budget)?;
        #[cfg(not(feature = "alloc"))]
        let members_budget = {
            let _ = mode;
            row_budget
        };
        let members = match epochs.completed_parents(parents, archived) {
            Ok(parents) => {
                Some(arena.prepare(parents, mutation, limits.sessions_per_room, members_budget)?)
            }
            Err(Error::Protocol(Fault::NotReady))
                if !matches!(mutation, EpochMutation::Join(_)) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let payload = (row_budget - members_budget)
            .checked_add(
                members
                    .as_ref()
                    .map_or(Ok(0), members::PreparedSnapshot::bytes)?,
            )
            .ok_or(Fault::Overflow)?;
        let row = EpochRow::hosted(hash, parents, mutation, None, 1);
        #[cfg(feature = "alloc")]
        let row = {
            let mut row = row;
            row.groups = groups;
            row.nonces = nonces;
            row
        };
        let table_budget = budget.checked_sub(payload).ok_or(Fault::Capacity)?;
        let slot = epochs.prepare_admission(table_budget)?;
        let bytes = payload.checked_add(slot.bytes()).ok_or(Fault::Overflow)?;
        Ok(EpochAdmission {
            row,
            slot,
            members,
            bytes,
        })
    }
}
#[cfg(feature = "alloc")]
#[derive(Clone, Copy)]
pub(crate) struct Nonce {
    /// Original value value.
    pub value: ShortHash,
    /// Original message value.
    pub message: Hash,
}
#[cfg(all(test, feature = "alloc"))]
pub(crate) fn identifier(profile: wire::profile::Profile, id: &ShortHash) -> (bool, u32) {
    identifier_order(profile.endian, id)
}
#[cfg(feature = "alloc")]
pub(crate) fn identifier_order(order: Endian, id: &ShortHash) -> (bool, u32) {
    match order {
        Endian::Little => (id[0] & 1 != 0, u32::from(id[0] >> 1)),
        Endian::Big => (id[0] & 0x80 != 0, u32::from(id[0] & 0x7f)),
    }
}
#[cfg(feature = "alloc")]
fn verified(group: &GroupRow) -> usize {
    group
        .confirmations
        .iter()
        .filter(|c| c.verified_mac)
        .count()
}
impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    pub(crate) fn epoch_message(
        &mut self,
        r: Slot,
        node: Slot,
        body: Body<'_>,
        archived: ArchivedEpochs<'_>,
    ) -> Result<(), Error> {
        let n = self.rooms.get(r)?.history.get(node)?;
        let hash = n.hash;
        let source = n.origin.require_live(self.instance)?;
        let (parents, mutation) = match body {
            Body::Leave { epoch } => (
                [*epoch, [0; 64]],
                EpochMutation::Leave(
                    n.auth
                        .and_then(|a| a.owner)
                        .ok_or(Fault::Authentication)?
                        .contact,
                ),
            ),
            Body::Merge {
                first_epoch,
                second_epoch,
                ..
            } => ([*first_epoch, *second_epoch], EpochMutation::Merge),
            _ => return Err(Fault::InvalidInput.into()),
        };
        if parents.contains(&hash) {
            return Err(Fault::Malformed.into());
        }
        if self.rooms.get(r)?.find_epoch(&hash).is_none() {
            let admitted = self.admit_epoch(
                r,
                EpochDraft {
                    hash,
                    parents,
                    mutation,
                },
                archived,
            )?;
            if self.rooms.get(r)?.epochs.get(admitted)?.is_complete() {
                self.publish_epoch(r, hash)?;
            }
        }
        for p in parents {
            if p != [0; 64]
                && self.rooms.get(r)?.find_epoch(&p).is_none()
                && archived.find(&p)?.is_none()
            {
                self.note_dependency(r, p, source)?;
            }
        }
        Ok(())
    }
    /// A complete restored snapshot can be reused only in the exact JOIN scope.
    pub(crate) fn join_epoch_draft(
        &mut self,
        r: Slot,
        node: Slot,
        parent: Hash,
        contact: ContactKey,
        archived: ArchivedEpochs<'_>,
    ) -> Result<Option<EpochDraft>, Error> {
        let row = self.rooms.get(r)?;
        let original = row.history.get(node)?;
        let source = original.origin.require_live(self.instance)?;
        let hash = original.hash;
        if hash == parent {
            return Err(Fault::Malformed.into());
        }
        if parent != [0; 64]
            && row.find_epoch(&parent).is_none()
            && archived.find(&parent)?.is_none()
        {
            self.note_dependency(r, parent, source)?;
            return Err(Fault::NotReady.into());
        }
        row.epochs.member_parent(&parent, archived)?;
        let parents = [parent, [0; 64]];
        let mutation = EpochMutation::Join(contact);
        if let Some(at) = row.find_epoch(&hash) {
            let existing = row.epochs.get(at)?;
            if existing.parents != parents
                || existing.mutation != mutation
                || !existing.is_complete()
            {
                return Err(Fault::Conflict.into());
            }
            return Ok(None);
        }
        Ok(Some(EpochDraft {
            hash,
            parents,
            mutation,
        }))
    }

    fn admit_epoch(
        &mut self,
        r: Slot,
        draft: EpochDraft,
        archived: ArchivedEpochs<'_>,
    ) -> Result<Slot, Error> {
        let limits = self.limits;
        let mut budget = RetainedBudget::new(&mut self.used, limits.total_bytes);
        let room = self.rooms.get_mut(r)?;
        let admission = draft.stage(
            &mut room.epochs,
            &mut room.member_arena,
            self.mode,
            limits,
            budget.remaining(),
            archived,
        )?;
        budget.charge(admission.bytes())?;
        Ok(admission.insert())
    }

    pub(crate) fn publish_epoch(&mut self, r: Slot, hash: Hash) -> Result<(), Error> {
        #[cfg(feature = "alloc")]
        let derives = self.mode.is_client();
        let room = self.rooms.get_mut(r)?;
        #[cfg(feature = "alloc")]
        if derives {
            room.derivation.arm();
            room.history.wake_epoch_decryption(&hash);
        }
        room.queue_dependants(&hash)?;
        self.event(Event::EpochChanged(self.event_room(r), hash))
    }

    pub(crate) fn refresh_epoch(
        &mut self,
        r: Slot,
        archived: ArchivedEpochs<'_>,
    ) -> Result<bool, Error> {
        let Some(s) = self.rooms.get(r)?.epochs.next_completable(archived)? else {
            return Ok(false);
        };
        self.reserve_events(1)?;
        let mut budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        let room = self.rooms.get_mut(r)?;
        room.complete_epoch_members(s, self.limits.sessions_per_room, &mut budget, archived)?;
        let hash = room.epochs.get(s)?.hash;
        if let Some(node) = room.find_node(&hash) {
            room.history.enqueue(node)?;
        }
        self.publish_epoch(r, hash)?;
        Ok(true)
    }
    /// Return the identities in the complete epoch, including retired contacts.
    /// Unknown or incomplete epochs cannot supply a membership snapshot.
    pub fn epoch_members(
        &self,
        room: Room<'id>,
        hash: &Hash,
    ) -> Result<impl ExactSizeIterator<Item = ContactId<'id>> + DoubleEndedIterator + '_, Error>
    {
        self.epoch_contacts(room, hash, ArchivedEpochs::Empty)
    }

    /// Read the exact authenticated membership at a working or archived epoch.
    ///
    /// # Errors
    /// Refuses a foreign root, unknown epoch or incomplete snapshot.
    pub fn epoch_members_with_history<'view>(
        &'view self,
        room: Room<'id>,
        hash: &Hash,
        history: &'view CommittedRoomHistory<'_, '_>,
    ) -> Result<impl ExactSizeIterator<Item = ContactId<'id>> + DoubleEndedIterator + 'view, Error>
    {
        self.check_working_history(self.check_room(room)?, history)?;
        self.epoch_contacts(room, hash, history.epochs())
    }

    fn epoch_contacts<'view>(
        &'view self,
        room: Room<'id>,
        hash: &Hash,
        archived: ArchivedEpochs<'view>,
    ) -> Result<
        impl ExactSizeIterator<Item = ContactId<'id>>
        + DoubleEndedIterator
        + 'view
        + use<'id, 'view, ROOMS>,
        Error,
    > {
        let row = self.rooms.get(self.check_room(room)?)?;
        if *hash == [0; 64] || row.find_epoch(hash).is_none() && archived.find(hash)?.is_none() {
            return Err(Fault::NotFound.into());
        }
        let members = row.completed_member_set(hash, archived)?;
        Ok(members.contacts().map(move |slot| self.contact_id(slot)))
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
