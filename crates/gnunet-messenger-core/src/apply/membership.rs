//! Admission and rotation of authenticated room member sessions.

use crate::{
    ContactKey, Core, Error, Event, Hash, PublicKey, SessionPhase, ShortHash, Slot, SourceRole,
    archive::{ArchivedEpochs, ArchivedSessions, CommittedRoomHistory},
    epoch::EpochAdmission,
    graph::{HistoryWorkspace, owner},
    room_history::{HistoryEntry, HistoryRead, LayeredHistory},
    state::{
        Authentication, ContactPlan, ContactRow, Owner, RoomRow, SessionKey, SessionRow,
        SessionTransition,
    },
    storage::RetainedBudget,
};
use core::num::NonZeroU64;
use gnunet_crypto::hash512;
use gnunet_types::Error as Fault;

#[cfg(all(test, feature = "alloc"))]
mod tests;

pub(super) enum SessionChange {
    Key { public: PublicKey, hpke: PublicKey },
    Id(ShortHash),
}

pub(super) struct JoinMembership {
    pub(super) id: ShortHash,
    pub(super) parent: Hash,
    pub(super) public: PublicKey,
    pub(super) hpke: PublicKey,
}

enum JoinIdentity {
    Existing {
        session: Slot,
        contact: ContactKey,
    },
    New {
        key: SessionKey,
        contact: JoinContact,
        minimum_session: usize,
    },
}

impl JoinIdentity {
    fn contact(&self) -> ContactKey {
        match self {
            Self::Existing { contact, .. } => *contact,
            Self::New { contact, .. } => contact.key(),
        }
    }

    fn minimum_slots(&self) -> (usize, usize) {
        match self {
            Self::Existing { .. } => (0, 0),
            Self::New {
                contact,
                minimum_session,
                ..
            } => (*minimum_session, contact.minimum_bytes()),
        }
    }
}

enum JoinContact {
    Shared(ContactKey),
    New {
        vacancy: ContactPlan,
        row: ContactRow,
    },
}

struct KeySuccessor {
    transition: Option<SessionTransition>,
    working: Option<Slot>,
}

fn same_signer_successor(
    room: &RoomRow<'_>,
    archived: ArchivedSessions<'_>,
    original: &SessionRow,
    key: SessionKey,
) -> Result<KeySuccessor, Error> {
    if let Some((at, next)) = room.find_session(key) {
        if next.public != original.public || next.id != original.id {
            return Err(Fault::Replay.into());
        }
        if next.contact != original.contact || next.archived {
            return Err(Fault::StaleGeneration.into());
        }
        return Ok(KeySuccessor {
            transition: next.transition,
            working: Some(at),
        });
    }
    let next = archived.find(key)?.ok_or(Fault::StaleGeneration)?;
    let owner = Owner {
        contact: original.contact,
        session: key,
    };
    if !next.matches_signer(owner, original.public) || next.signer().id != original.id {
        return Err(Fault::Replay.into());
    }
    Ok(KeySuccessor {
        transition: next.transition(),
        working: None,
    })
}

impl JoinContact {
    fn key(&self) -> ContactKey {
        match self {
            Self::Shared(key) => *key,
            Self::New { vacancy, .. } => vacancy.key,
        }
    }

    fn minimum_bytes(&self) -> usize {
        match self {
            Self::Shared(_) => 0,
            Self::New { vacancy, .. } => vacancy.minimum_bytes,
        }
    }
}

fn anonymous_context(mut key: Hash, id: &ShortHash) -> Hash {
    for (byte, digest) in key.iter_mut().zip(hash512(id)) {
        *byte ^= digest;
    }
    key
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    fn prepare_join_contact(
        &self,
        room: &RoomRow<'id>,
        id: ShortHash,
        public: PublicKey,
    ) -> Result<JoinContact, Error> {
        let context = (public == self.anonymous).then(|| anonymous_context(room.key, &id));
        if let Some((s, _)) = self
            .contacts
            .iter()
            .find(|(_, c)| c.canonical && c.key == public && c.anonymous_context == context)
        {
            return Ok(JoinContact::Shared(s));
        }
        Ok(JoinContact::New {
            vacancy: self.contacts.plan_slot()?,
            row: ContactRow {
                key: public,
                name: None,
                anonymous_context: context,
                #[cfg(feature = "alloc")]
                local: Some(public) == room.local_public,
                canonical: true,
            },
        })
    }
    pub(super) fn apply_join(
        &mut self,
        r: Slot,
        node: Slot,
        join: JoinMembership,
        archived: ArchivedEpochs<'_>,
    ) -> Result<(), Error> {
        let JoinMembership {
            id,
            parent,
            public,
            hpke,
        } = join;
        let room = self.rooms.get(r)?;
        let hash = room.history.get(node)?.hash;
        let prior = room.sessions.iter().find_map(|(s, m)| {
            (m.id == id
                && m.public == public
                && (m.phase != SessionPhase::Completed
                    || m.archived && m.historical_phase == SessionPhase::Active)
                && m.transition.is_none())
            .then_some((s, m.contact))
        });
        let limits = self.limits;
        let identity = if let Some((session, contact)) = prior {
            JoinIdentity::Existing { session, contact }
        } else {
            JoinIdentity::New {
                minimum_session: room.sessions.minimum_slot_bytes()?,
                key: SessionKey::first(
                    room.lineage
                        .checked_add(1)
                        .and_then(NonZeroU64::new)
                        .ok_or(Fault::Overflow)?,
                ),
                contact: self.prepare_join_contact(room, id, public)?,
            }
        };
        let contact = identity.contact();
        let (minimum_session, minimum_contact) = identity.minimum_slots();
        self.reserve_events(4)?;
        let epoch = self.join_epoch_draft(r, node, parent, contact, archived)?;
        let epoch_changed = epoch.is_some();
        let (session, new_contact) = {
            let room = self.rooms.get_mut(r)?;
            let mut budget = RetainedBudget::new(&mut self.used, limits.total_bytes);
            let remaining = budget.remaining();
            // Each table's growth must preserve space for the remaining slots.
            // The JOIN publishes no table or byte charge until all are staged.
            let epoch_budget = remaining
                .checked_sub(minimum_session)
                .and_then(|bytes| bytes.checked_sub(minimum_contact))
                .ok_or(Fault::Capacity)?;
            let epoch = epoch
                .map(|epoch| {
                    epoch.stage(
                        &mut room.epochs,
                        &mut room.member_arena,
                        self.mode,
                        limits,
                        epoch_budget,
                        archived,
                    )
                })
                .transpose()?;
            let epoch_bytes = epoch.as_ref().map_or(0, EpochAdmission::bytes);
            let joined = match identity {
                JoinIdentity::Existing { session, .. } => {
                    budget.charge(epoch_bytes)?;
                    (session, false)
                }
                JoinIdentity::New {
                    key, contact: plan, ..
                } => {
                    let remaining = remaining.checked_sub(epoch_bytes).ok_or(Fault::Capacity)?;
                    let pending_contact = match plan {
                        JoinContact::Shared(_) => None,
                        JoinContact::New { vacancy, row } => {
                            let budget = remaining
                                .checked_sub(minimum_session)
                                .ok_or(Fault::Capacity)?;
                            let slot = self.contacts.prepare_admission(budget)?;
                            if slot.key() != vacancy.key {
                                return Err(Fault::Conflict.into());
                            }
                            Some((slot, row))
                        }
                    };
                    let contact_bytes =
                        pending_contact.as_ref().map_or(0, |(slot, _)| slot.bytes());
                    let session = room.sessions.prepare_admission(
                        remaining
                            .checked_sub(contact_bytes)
                            .ok_or(Fault::Capacity)?,
                    )?;
                    let bytes = epoch_bytes
                        .checked_add(session.bytes())
                        .and_then(|bytes| bytes.checked_add(contact_bytes))
                        .ok_or(Fault::Overflow)?;
                    budget.charge(bytes)?;
                    let created = pending_contact.is_some();
                    if let Some((slot, row)) = pending_contact {
                        slot.insert(row);
                    }
                    let session = session.insert(SessionRow {
                        contact,
                        id,
                        public,
                        hpke,
                        entry_hpke: hpke,
                        key,
                        known_from: room.sequence,
                        phase: SessionPhase::Active,
                        first_bound: hash,
                        last_bound: hash,
                        transition: None,
                        completed_at: None,
                        archived: false,
                        historical_phase: SessionPhase::Active,
                    });
                    room.lineage = key.lineage();
                    (session, created)
                }
            };
            if let Some(epoch) = epoch {
                epoch.insert();
            }
            joined
        };
        if new_contact {
            self.event(Event::ContactChanged(self.contact_id(contact)))?;
        }
        {
            let room = self.rooms.get_mut(r)?;
            let s = room.sessions.get_mut(session)?;
            let resumed = s.archived && s.historical_phase == SessionPhase::Active;
            s.archived = false;
            s.historical_phase = SessionPhase::Active;
            s.phase = SessionPhase::Active;
            if !resumed {
                s.first_bound = hash;
            }
            s.last_bound = hash;
            s.hpke = hpke;
            s.completed_at = None;
            let signer = owner(s);
            room.cancel_session_completion(session);
            let a = room
                .history
                .get_mut(node)?
                .auth
                .as_mut()
                .ok_or(Fault::Authentication)?;
            a.owner = Some(signer);
            a.session = Some(session);
            let own = Some(public) == room.local_public && Some(id) == room.local_id;
            if self.mode.is_client() {
                // Source readiness is settled only by the original JOIN's
                // independent full-write and authenticated-echo observations.
                if own
                    && room
                        .history
                        .get(node)?
                        .origin
                        .live(self.instance)
                        .is_some_and(|origin| {
                            room.sources.get(origin.slot).is_ok_and(|source| {
                                source.role == SourceRole::Client
                                    && source.create_written
                                    && !source.join_required
                                    && source.public == Some(public)
                                    && source.member_id == Some(id)
                            })
                        })
                {
                    room.joined = true;
                }
            } else if own {
                room.joined = true;
                for (_, source) in room.sources.iter_mut() {
                    if source.member_id == Some(id) {
                        source.join_required = false;
                    }
                }
            }
        }
        if epoch_changed {
            self.publish_epoch(r, hash)?;
        }
        self.wake_senders(r)?;
        self.event(Event::MemberChanged(
            self.member_id(r, session),
            SessionPhase::Active,
        ))?;
        Ok(())
    }
    // Resolve only an unapplied KEY whose verified signing identity remains
    // identical across actual successor sessions. Historical hashes and every
    // other message keep their original authentication; arrival order alone is
    // not permission to advance a cached owner to a later generation.
    fn key_successor(
        &mut self,
        r: Slot,
        node: Slot,
        auth: Authentication,
        archive: Option<&CommittedRoomHistory<'_, '_>>,
    ) -> Result<Slot, Error> {
        let row = self.rooms.get(r)?;
        let (first, original) = row.resolve_signing_session(auth)?;
        let Some(anchor) = original.transition else {
            return Ok(first);
        };
        let archived = archive
            .map(CommittedRoomHistory::sessions)
            .unwrap_or_default();
        let next_key = original.key.successor()?;
        let successor = same_signer_successor(row, archived, original, next_key)?;
        let mut history = LayeredHistory::new(
            row.history_snapshot(),
            archive.map(CommittedRoomHistory::detached_history),
        )?;
        let root = history
            .locate(&row.history.get(node)?.hash)?
            .ok_or(Fault::Conflict)?;
        let prove = |workspace: &mut HistoryWorkspace<'_>| {
            let mut ancestry = workspace.start_history(history, root)?;
            let mut missing = false;
            let mut transition = anchor;
            let mut key = next_key;
            let mut next = successor;
            // Each step advances to an exact generation in the selected history.
            loop {
                let anchor = ancestry
                    .locate(&transition.anchor)?
                    .ok_or(Fault::Conflict)?;
                // Reuse the same frontier for each required transition. Stop
                // once all anchors are reached, even in a long archived room.
                while !ancestry.contains(anchor) {
                    let Some((_, entry)) = ancestry.pop()? else {
                        return Err(if missing {
                            Fault::NotReady
                        } else {
                            Fault::Replay
                        }
                        .into());
                    };
                    let HistoryEntry::Accepted(facts) = entry else {
                        missing = true;
                        continue;
                    };
                    for hash in facts.parents.iter().filter(|hash| **hash != [0; 64]) {
                        if let Some(parent) = ancestry.locate(hash)? {
                            ancestry.schedule(parent)?;
                        } else {
                            missing = true;
                        }
                    }
                }
                let Some(edge) = next.transition else {
                    return next.working.ok_or_else(|| Fault::StaleGeneration.into());
                };
                key = key.successor()?;
                next = same_signer_successor(row, archived, original, key)?;
                transition = edge;
            }
        };
        if let Some(workspace) = self.ancestry.as_mut() {
            return prove(workspace);
        }
        #[cfg(not(feature = "alloc"))]
        return Err(Fault::Conflict.into());
        #[cfg(feature = "alloc")]
        {
            let (resident, detached) = history.layout().widths();
            let width = resident.checked_add(detached).ok_or(Fault::Overflow)?;
            let mut workspace = HistoryWorkspace::budgeted(width, self.remaining_bytes())?;
            prove(&mut workspace)
        }
    }
    pub(super) fn switch_session(
        &mut self,
        r: Slot,
        node: Slot,
        change: SessionChange,
        archive: Option<&CommittedRoomHistory<'_, '_>>,
    ) -> Result<(), Error> {
        let auth = self
            .rooms
            .get(r)?
            .history
            .get(node)?
            .auth
            .ok_or(Fault::Authentication)?;
        let old = match change {
            SessionChange::Key { .. } => self.key_successor(r, node, auth, archive)?,
            SessionChange::Id(_) => auth.session.ok_or(Fault::Authentication)?,
        };
        let old_row = self.rooms.get(r)?.sessions.get(old)?;
        if old_row.transition.is_some() || old_row.phase == SessionPhase::Completed {
            return Err(Fault::Replay.into());
        }
        let (public, hpke, id) = match change {
            SessionChange::Key { public, hpke } => (public, hpke, old_row.id),
            SessionChange::Id(id) => (old_row.public, old_row.hpke, id),
        };
        if public == old_row.public && id == old_row.id && hpke == old_row.hpke {
            return Err(Fault::Replay.into());
        }
        let key = old_row.key.successor()?;
        let hash = self.rooms.get(r)?.history.get(node)?.hash;
        let contact = old_row.contact;
        let successor = SessionRow {
            contact,
            id,
            public,
            hpke,
            entry_hpke: hpke,
            key,
            known_from: old_row.known_from,
            phase: SessionPhase::Active,
            first_bound: old_row.first_bound,
            last_bound: hash,
            transition: None,
            completed_at: None,
            archived: false,
            historical_phase: SessionPhase::Active,
        };
        let old_public = old_row.public;
        let old_id = old_row.id;
        let resolved_auth = Authentication {
            owner: Some(owner(old_row)),
            session: Some(old),
            ..auth
        };
        let canonical = matches!(change, SessionChange::Key { .. }).then(|| {
            !self.contacts.iter().any(|(s, c)| {
                s != contact && c.canonical && c.key == public && c.anonymous_context.is_none()
            })
        });
        self.reserve_events(2)?;
        let room = self.rooms.get_mut(r)?;
        let auth = &mut room.history.get_mut(node)?.auth;
        let contact_row = self.contacts.get_mut(contact)?;
        let mut budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        let admission = room.sessions.prepare_admission(budget.remaining())?;
        budget.charge(admission.bytes())?;
        let next = admission.insert(successor);
        // The original contact and causal owner may change only once the
        // successor has a charged slot.
        if let Some(canonical) = canonical {
            contact_row.key = public;
            contact_row.canonical = canonical;
        }
        contact_row.anonymous_context =
            (public == self.anonymous).then(|| anonymous_context(room.key, &id));
        *auth = Some(resolved_auth);
        let previous = room.sessions.get_mut(old)?;
        previous.transition = Some(SessionTransition { anchor: hash });
        previous.phase = SessionPhase::Closing;
        previous.last_bound = hash;
        for (_, s) in room.sources.iter_mut() {
            if s.public == Some(old_public) && s.member_id == Some(old_id) {
                s.public = Some(public);
                s.member_id = Some(id);
                s.pending_member_id = None;
            }
        }
        if room.local_public == Some(old_public) && room.local_id == Some(old_id) {
            room.local_public = Some(public);
            room.local_id = Some(id);
        }
        room.schedule_completion(old)?;
        self.wake_senders(r)?;
        self.event(Event::MemberChanged(
            self.member_id(r, next),
            SessionPhase::Active,
        ))?;
        self.event(Event::ContactChanged(self.contact_id(contact)))?;
        Ok(())
    }
}
