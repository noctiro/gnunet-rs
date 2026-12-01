//! Project a settled working set into a page and a successor checkpoint.

use super::sessions::SettledSession;
use super::{page::detachable_kind, *};
mod contacts;
use contacts::ContactCut;

/// Stable key of a completed session nominated for a room's next durable cut.
/// It has no working slot or live member authority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SessionArchiveKey(pub(super) SessionKey);

#[derive(Clone, Copy)]
pub(super) struct DetachedRows<'a> {
    pub(super) hashes: &'a [Hash],
    pub(super) sessions: &'a [SessionArchiveKey],
}

#[derive(Clone, Copy)]
pub(super) struct Selection<'turn> {
    room: Slot,
    rows: DetachedRows<'turn>,
    contacts: &'turn [Option<ContactKey>],
}

impl<'turn> Selection<'turn> {
    pub(super) fn contains(self, room: Slot, hash: &Hash) -> bool {
        room == self.room && self.rows.hashes.binary_search(hash).is_ok()
    }

    pub(super) fn contains_session(self, room: Slot, key: SessionKey) -> bool {
        room == self.room
            && self
                .rows
                .sessions
                .binary_search(&SessionArchiveKey(key))
                .is_ok()
    }

    pub(super) fn retires_contact(self, key: ContactKey) -> bool {
        self.contacts.binary_search(&Some(key)).is_ok()
    }

    fn with_retired_contacts<'a>(self, contacts: &'a [Option<ContactKey>]) -> Selection<'a>
    where
        'turn: 'a,
    {
        Selection {
            room: self.room,
            rows: self.rows,
            contacts,
        }
    }
}

/// Exclusive working-state selection for one native graph-page publication.
/// Encoding or dropping the selection leaves the working graph unchanged.
/// Only the original storage owner can decide when the cutover is confirmed.
#[must_use]
pub struct GraphDetachment<'turn, 'id, const ROOMS: usize> {
    core: &'turn mut Core<'id, ROOMS>,
    room: Room<'id>,
    selection: Selection<'turn>,
    contacts: ContactCut,
    released: usize,
    deletable_originals: usize,
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Number of currently occupied working graph slots in this room.
    ///
    /// # Errors
    /// Refuses an invalid or foreign room.
    pub fn working_messages(&self, room: Room<'id>) -> Result<usize, Error> {
        Ok(self.rooms.get(self.check_room(room)?)?.history.len())
    }

    /// Number of resident membership epoch slots, excluding committed history.
    ///
    /// # Errors
    /// Refuses an invalid or foreign room.
    pub fn working_epochs(&self, room: Room<'id>) -> Result<usize, Error> {
        Ok(self.rooms.get(self.check_room(room)?)?.epochs.len())
    }

    /// Number of occupied working session slots, including any awaiting completion.
    ///
    /// # Errors
    /// Refuses an invalid or foreign room.
    pub fn working_sessions(&self, room: Room<'id>) -> Result<usize, Error> {
        Ok(self.rooms.get(self.check_room(room)?)?.sessions.len())
    }

    /// Number of flags needed to select completed sessions in the current room.
    /// The capacity can grow when more working sessions are admitted.
    ///
    /// # Errors
    /// Refuses non-service state or a foreign, stale or absent room.
    pub fn session_detachment_flags(&self, room: Room<'id>) -> Result<usize, Error> {
        Ok(self.detachment_room(room)?.sessions.backed_slots())
    }

    /// Enumerate completed sessions that no unapplied original or operation needs.
    /// Supply at least [`Self::session_detachment_flags`] scratch flags. A
    /// single scan marks which working sessions are still needed.
    ///
    /// # Errors
    /// Refuses non-service state, an invalid room or insufficient scratch.
    pub fn detachable_sessions(
        &self,
        room: Room<'id>,
        blocked: &mut [bool],
    ) -> Result<impl Iterator<Item = SessionArchiveKey>, Error> {
        let row = self.detachment_room(room)?;
        let blocked = blocked
            .get_mut(..row.sessions.backed_slots())
            .ok_or(Fault::Capacity)?;
        blocked.fill(false);
        for at in pending_sessions(row) {
            *blocked.get_mut(at.index).ok_or(Fault::Conflict)? = true;
        }
        Ok(row
            .sessions
            .iter()
            .filter(move |(at, _)| !blocked[at.index])
            .filter_map(|(_, session)| {
                SettledSession::from_working(session).map(|fact| SessionArchiveKey(fact.key()))
            }))
    }

    /// Enumerate working graph rows eligible to move into a durable page.
    /// The native owner must keep any rows needed by an operation that cannot
    /// read from the committed page after the move.
    ///
    /// # Errors
    /// Refuses non-service state or a foreign, stale or absent room.
    pub fn detachable_messages(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = &Hash> + '_, Error> {
        let row = self.detachment_room(room)?;
        Ok(row
            .history
            .iter()
            .filter_map(|(_, node)| eligible(row, node).map(|_| &node.hash)))
    }

    /// Enumerate graph rows whose removal also frees a settled epoch slot.
    ///
    /// # Errors
    /// Refuses non-service state or a foreign, stale or absent room.
    pub fn detachable_epochs(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = &Hash> + '_, Error> {
        let row = self.detachment_room(room)?;
        Ok(row.epochs.iter().filter_map(|(_, epoch)| {
            let node = row.history.get(row.find_node(&epoch.hash)?).ok()?;
            eligible(row, node).map(|_| &node.hash)
        }))
    }

    /// Preflight an exact sorted selection and lend exclusive mutation
    /// authority until it settles or is dropped. The room's acceptance cursor
    /// and current membership and frontier anchors stay in the working image.
    ///
    /// # Errors
    /// Refuses missing, busy, unsettled, already detached or unordered rows,
    /// or an inconsistent original storage reference or byte charge.
    pub fn begin_graph_detachment<'turn>(
        &'turn mut self,
        room: Room<'id>,
        hashes: &'turn [Hash],
    ) -> Result<GraphDetachment<'turn, 'id, ROOMS>, Error> {
        self.begin_history_detachment(room, hashes, &[])
    }

    /// Select settled graph rows and completed sessions for a single atomic cut.
    /// Each selection is strictly ordered; at least one must contain a row.
    /// A session can settle even while its closing original is still on the frontier.
    ///
    /// # Errors
    /// Refuses an invalid order or a working, busy, stale or foreign record.
    pub fn begin_history_detachment<'turn>(
        &'turn mut self,
        room: Room<'id>,
        hashes: &'turn [Hash],
        sessions: &'turn [SessionArchiveKey],
    ) -> Result<GraphDetachment<'turn, 'id, ROOMS>, Error> {
        if hashes.is_empty() && sessions.is_empty()
            || hashes.windows(2).any(|pair| pair[0] >= pair[1])
            || sessions.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Fault::InvalidInput.into());
        }
        let _ = u8::try_from(hashes.len()).map_err(|_| Fault::Capacity)?;
        let _ = u8::try_from(sessions.len()).map_err(|_| Fault::Capacity)?;
        let row = self.detachment_room(room)?;
        let selection = Selection {
            room: room.slot,
            rows: DetachedRows { hashes, sessions },
            contacts: &[],
        };
        let mut contacts = ContactCut::new();
        if !sessions.is_empty() {
            let mut found = 0;
            for (_, session) in row
                .sessions
                .iter()
                .filter(|(_, session)| selection.contains_session(room.slot, session.key))
            {
                SettledSession::from_working(session).ok_or(Fault::NotReady)?;
                contacts.add(session.contact)?;
                found += 1;
            }
            if found != sessions.len() {
                return Err(Fault::NotFound.into());
            }
        }
        if !sessions.is_empty()
            && pending_sessions(row).any(|at| {
                row.sessions
                    .get(at)
                    .is_ok_and(|session| selection.contains_session(room.slot, session.key))
            })
        {
            return Err(Fault::NotReady.into());
        }
        contacts.remove_retained(self.rooms.iter().flat_map(|(slot, row)| {
            row.sessions.iter().filter_map(move |(_, session)| {
                (!selection.contains_session(slot, session.key)).then_some(session.contact)
            })
        }));
        let mut released = 0usize;
        for key in contacts.keys().iter().flatten() {
            if let Some(name) = &self.contacts.get(*key)?.name {
                self.names.expose(name)?;
                released = released
                    .checked_add(name.capacity())
                    .ok_or(Fault::Overflow)?;
            }
        }
        let mut deletable_originals = 0usize;
        for hash in hashes {
            let node = row
                .history
                .get(row.find_node(hash).ok_or(Fault::NotFound)?)?;
            let kind = eligible(row, node).ok_or(Fault::NotReady)?;
            if row.alias(hash) != kind.retains_epoch_alias().then_some(node.epoch) {
                return Err(Fault::NotReady.into());
            }
            node.original(&self.frames)?;
            released = released
                .checked_add(node.payload_bytes())
                .ok_or(Fault::Overflow)?;
            if let Some(epoch) = row.find_epoch(hash) {
                let members = row
                    .epochs
                    .get(epoch)?
                    .members
                    .as_ref()
                    .ok_or(Fault::NotReady)?;
                released = released
                    .checked_add(members.owned_bytes()?)
                    .ok_or(Fault::Overflow)?;
            }
            if node.has_original() && kind.is_deletable() {
                deletable_originals += 1;
            }
        }
        self.used.checked_sub(released).ok_or(Fault::Conflict)?;
        Ok(GraphDetachment {
            core: self,
            room,
            selection,
            contacts,
            released,
            deletable_originals,
        })
    }

    fn detachment_room(&self, room: Room<'id>) -> Result<&RoomRow<'id>, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        self.rooms.get(self.check_room(room)?)
    }
}

impl<const ROOMS: usize> GraphDetachment<'_, '_, ROOMS> {
    /// Exact output length for a resident page, including the reserved space
    /// for future DELETE metadata.
    ///
    /// # Errors
    /// Refuses an unavailable original or an extent beyond the limit.
    #[cfg(feature = "std")]
    pub fn resident_page_bytes(
        &self,
        identity: GraphPageIdentity,
        prior: Option<&CommittedGraphPage<'_, '_>>,
        maximum: usize,
    ) -> Result<usize, Error> {
        let reserved = self.deletion_reserve(prior)?;
        let cap = maximum.checked_sub(reserved).ok_or(Fault::Capacity)?;
        Ok(self
            .core
            .graph_page_bytes(self.room, identity, prior, self.selection.rows, cap)?
            + reserved)
    }

    /// Encode the page from the exact selection. Keep space for each deletable
    /// original's optional deletion deadline and signed deletion hash.
    ///
    /// # Errors
    /// Refuses an invalid identity, altered original, or insufficient space.
    pub fn prepare_page_into<'output>(
        &self,
        identity: GraphPageIdentity,
        output: &'output mut [u8],
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedGraphPageRef<'output>, Error> {
        self.prepare_page(identity, None, output, read)
    }

    /// Keep every previously selected row, and merge the newly detached rows
    /// in canonical hash order under a newer identity for the same page slot.
    ///
    /// # Errors
    /// Refuses a stale or incompatible page, duplicate hashes, altered
    /// originals, or insufficient space including future deletion metadata.
    pub fn extend_page_into<'output>(
        &self,
        prior: &CommittedGraphPage<'_, '_>,
        identity: GraphPageIdentity,
        output: &'output mut [u8],
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedGraphPageRef<'output>, Error> {
        self.prepare_page(identity, Some(prior), output, read)
    }

    fn prepare_page<'output>(
        &self,
        identity: GraphPageIdentity,
        prior: Option<&CommittedGraphPage<'_, '_>>,
        output: &'output mut [u8],
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedGraphPageRef<'output>, Error> {
        let timer_bytes = self.deletion_reserve(prior)?;
        let end = output
            .len()
            .checked_sub(timer_bytes)
            .ok_or(Fault::Capacity)?;
        self.core.prepare_extended_graph_page(
            self.room,
            identity,
            prior,
            self.selection.rows,
            &mut output[..end],
            read,
        )
    }

    fn deletion_reserve(&self, prior: Option<&CommittedGraphPage<'_, '_>>) -> Result<usize, Error> {
        Ok(self.deletable_originals * page::DELETION_BYTES
            + prior.map_or(Ok(0), CommittedGraphPage::deletion_reserve)?)
    }

    /// Encode the matching working checkpoint and its retained frame index.
    /// The selected rows and any first-write aliases live only in the page.
    ///
    /// # Errors
    /// Refuses invalid checkpoint state, missing originals or a full output.
    pub fn prepare_checkpoint_into<'output>(
        &self,
        output: &'output mut [u8],
        originals: &mut ArchiveOriginals<'_>,
        read: impl FnMut(ArchiveOriginalRange, &mut [u8]) -> Result<(), Error>,
    ) -> Result<PreparedArchiveRef<'output>, Error> {
        let selection = self.selection.with_retired_contacts(self.contacts.keys());
        self.core
            .prepare_projected_archive_into(output, originals, read, Some(selection))
    }

    /// Own the matching checkpoint for an asynchronous store. Working resident
    /// originals can be shared with the checkpoint; selected rows belong only
    /// to the page.
    ///
    /// # Errors
    /// Refuses invalid checkpoint state, unavailable originals or a full output.
    #[cfg(feature = "std")]
    pub fn prepare_streamed_checkpoint(
        &mut self,
        maximum: usize,
    ) -> Result<StreamedArchive, Error> {
        let selection = self.selection.with_retired_contacts(self.contacts.keys());
        self.core
            .prepare_streamed_projection(maximum, Some(selection))
    }

    /// Settle only after the exact page and checkpoint become authoritative
    /// together. Release the selected frame and graph slots and install the
    /// new working original offsets. An unknown outcome requires reopening.
    ///
    /// # Errors
    /// Rejects an inconsistent projection or custody state. If this happens
    /// after publication, retire the Core and recover from the selected root.
    pub fn settle(self, originals: &ArchiveOriginals<'_>) -> Result<(), Error> {
        self.core
            .settle_projected_archive(originals, Some(self.selection))?;
        self.release_selected()
    }

    /// Settle a streamed cut after its checkpoint and page are selected by
    /// the original storage owner. Keep all nonselected originals resident.
    ///
    /// # Errors
    /// A custody mismatch after publication requires retiring the Core and
    /// recovering from the selected root.
    #[cfg(feature = "std")]
    pub fn settle_resident(self) -> Result<(), Error> {
        self.release_selected()
    }

    fn release_selected(self) -> Result<(), Error> {
        let Self {
            core,
            selection,
            contacts,
            released,
            ..
        } = self;
        let used = core.used.checked_sub(released).ok_or(Fault::Conflict)?;
        let room = core.rooms.get_mut(selection.room)?;
        let mut reclaimed_epoch = false;
        for hash in selection.rows.hashes {
            // Preflight checked the exact association or its required absence.
            room.remove_alias(hash)?;
            if let Some(epoch) = room.find_epoch(hash) {
                room.epochs.remove(epoch)?;
                reclaimed_epoch = true;
            }
        }
        if reclaimed_epoch {
            room.member_arena.compact(&mut room.epochs)?;
        }
        if !selection.rows.hashes.is_empty() {
            room.history.remove_matching(
                |_, node| selection.contains(selection.room, &node.hash),
                |node| {
                    if let Some(frame) = node.frame {
                        core.frames.remove(frame)?;
                    }
                    Ok(())
                },
            )?;
        }
        if !selection.rows.sessions.is_empty() {
            for (_, node) in room.history.iter_mut() {
                if let Some(auth) = &mut node.auth
                    && auth.owner.is_some_and(|owner| {
                        selection.contains_session(selection.room, owner.session)
                    })
                {
                    auth.session = None;
                }
            }
            for index in 0..room.sessions.backed_slots() {
                if let Some(at) = room.sessions.slot_at(index)
                    && selection.contains_session(selection.room, room.sessions.get(at)?.key)
                {
                    room.cancel_session_completion(at);
                    room.sessions.remove(at)?;
                }
            }
        }
        room.has_detached_facts = true;
        for key in contacts.keys().iter().flatten() {
            if let Some(name) = core.contacts.remove(*key)?.name {
                core.names.remove(name)?;
            }
        }
        core.used = used;
        core.restart_ready_passes();
        Ok(())
    }
}

fn eligible(room: &RoomRow<'_>, node: &Node) -> Option<DetachedKind> {
    let kind = detachable_kind(node)?;
    let hash = node.hash;
    (hash != room.last_message
        && hash != room.current_epoch
        && (!crate::graph::epoch_kind(node.kind)
            || !node.semantic_applied
            || room
                .find_epoch(&hash)
                .and_then(|slot| room.epochs.get(slot).ok())
                .is_some_and(|epoch| epoch.is_complete() && !epoch.has_client_secrets()))
        && room.frontier_base != Some(hash)
        && room.frontier_control_hash != Some(hash)
        && !room.history.frontier().contains(&hash)
        && !room.missing.iter().any(|(_, missing)| missing.hash == hash)
        && !room.operations.iter().any(|(_, operation)| {
            operation.binding.message == hash
                || operation.binding.epoch == hash
                || matches!(operation.job, Job::Sign { previous, .. } if previous == hash)
        }))
    .then_some(kind)
}

fn pending_author(node: &Node) -> Option<&Authentication> {
    if node.semantic_applied || matches!(node.phase, MessagePhase::Rejected | MessagePhase::Deleted)
    {
        return None;
    }
    node.auth.as_ref()
}

fn pending_sessions<'a>(room: &'a RoomRow<'_>) -> impl Iterator<Item = Slot> + 'a {
    let originals = room.history.iter().filter_map(|(_, node)| {
        let auth = pending_author(node)?;
        auth.session
            .or_else(|| room.find_session(auth.owner?.session).map(|(at, _)| at))
    });
    let operations = room.operations.iter().filter_map(|(_, operation)| {
        if matches!(
            operation.phase,
            OperationPhase::Complete | OperationPhase::Cancelled | OperationPhase::Failed
        ) {
            return None;
        }
        operation.binding.member
    });
    originals.chain(operations)
}
