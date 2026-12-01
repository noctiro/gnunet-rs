//! Validate signing lineage against the same selected working and detached graph.

use super::{Fault, RoomGraph};
use crate::{
    Core, Error, Hash, MessagePhase, SessionPhase,
    archive::sessions::{SessionFact, TransitionProof},
    state::{Owner, RoomRow, SessionKey},
    wire::envelope::Kind,
};

pub(super) struct Anchor {
    kind: Kind,
    phase: MessagePhase,
    applied: bool,
    owner: Option<Owner>,
    proof: Option<TransitionProof>,
}

impl Anchor {
    pub(super) const fn new(
        kind: Kind,
        phase: MessagePhase,
        applied: bool,
        owner: Option<Owner>,
        proof: Option<TransitionProof>,
    ) -> Self {
        Self {
            kind,
            phase,
            applied,
            owner,
            proof,
        }
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    pub(super) fn check_sessions(
        &self,
        room: &RoomRow<'id>,
        history: &RoomGraph<'_, 'id, '_, '_>,
        image: Option<&[u8]>,
    ) -> Result<(), Error> {
        let archived = history.sessions();
        let find = |key| -> Result<Option<SessionFact>, Error> {
            if let Some((_, row)) = room.find_session(key) {
                return Ok(Some(SessionFact::working(row)));
            }
            Ok(archived.find(key)?.map(|row| row.fact))
        };
        for (_, row) in room.sessions.iter() {
            if !row.archived || row.phase != SessionPhase::Completed {
                return Err(Fault::Malformed.into());
            }
            if row
                .completed_at
                .is_some_and(|at| at < row.known_from || at > room.sequence)
            {
                return Err(Fault::Malformed.into());
            }
            self.check_session(
                room,
                history,
                image,
                SessionFact::working(row),
                row.original_phase(),
                &find,
            )?;
        }
        for settled in archived.facts() {
            let row = settled?.fact;
            if room.find_session(row.key).is_some() {
                return Err(Fault::Conflict.into());
            }
            self.check_session(room, history, image, row, SessionPhase::Completed, &find)?;
        }
        Ok(())
    }

    fn check_session(
        &self,
        room: &RoomRow<'id>,
        history: &RoomGraph<'_, 'id, '_, '_>,
        image: Option<&[u8]>,
        row: SessionFact,
        phase: SessionPhase,
        find: &impl Fn(SessionKey) -> Result<Option<SessionFact>, Error>,
    ) -> Result<(), Error> {
        self.contacts.check_issued(row.contact)?;
        if row.key.lineage() > room.lineage || row.known_from > room.sequence {
            return Err(Fault::Malformed.into());
        }
        let owner = row.owner();
        let anchor = |hash| self.session_anchor(room, history, image, hash);
        if row.first_bound != [0; 64] {
            let first = anchor(&row.first_bound)?;
            let epoch_complete = room
                .find_epoch(&row.first_bound)
                .and_then(|slot| room.epochs.get(slot).ok())
                .is_some_and(crate::state::EpochRow::is_complete)
                || history.epochs().find(&row.first_bound)?.is_some();
            if first.kind != Kind::JOIN
                || !first.applied
                || !epoch_complete
                || first.owner.is_none_or(|first| !owner.covers(first))
            {
                return Err(Fault::Authentication.into());
            }
        }
        if row.last_bound != [0; 64]
            && anchor(&row.last_bound)?
                .owner
                .is_none_or(|last| !owner.covers(last))
        {
            return Err(Fault::Authentication.into());
        }
        if let Some(previous) = row.key.predecessor() {
            let previous = find(previous)?.ok_or(Fault::Malformed)?;
            if previous.transition.is_none() {
                return Err(Fault::Malformed.into());
            }
        }
        if let Some(edge) = row.transition {
            let next = find(row.key.successor()?)?.ok_or(Fault::Malformed)?;
            let signed = anchor(&edge.anchor)?;
            if next.contact != row.contact
                || next.known_from != row.known_from
                || !matches!(phase, SessionPhase::Closing | SessionPhase::Completed)
                || !matches!(signed.kind, Kind::KEY | Kind::ID)
                || !signed.applied
                || signed.owner != Some(owner)
            {
                return Err(Fault::Malformed.into());
            }
            if signed.phase != MessagePhase::Deleted
                && signed.proof.is_none_or(|proof| !proof.matches(row, next))
            {
                return Err(Fault::Authentication.into());
            }
        }
        Ok(())
    }

    fn session_anchor(
        &self,
        room: &RoomRow<'id>,
        history: &RoomGraph<'_, 'id, '_, '_>,
        image: Option<&[u8]>,
        hash: &Hash,
    ) -> Result<Anchor, Error> {
        if let Some(at) = room.find_node(hash) {
            let node = room.history.get(at)?;
            let proof = if matches!(node.kind, Kind::KEY | Kind::ID) {
                let raw = match node.archived_original() {
                    Some(range) => Some(range.in_image(image.ok_or(Fault::Malformed)?)?),
                    None => node.original(&self.frames)?,
                };
                raw.map(|raw| node.decode_original(raw))
                    .transpose()?
                    .and_then(TransitionProof::from_message)
            } else {
                None
            };
            return Ok(Anchor::new(
                node.kind,
                node.phase,
                node.semantic_applied,
                node.auth.and_then(|auth| auth.owner),
                proof,
            ));
        }
        history
            .detached_anchor(hash)?
            .ok_or_else(|| Fault::Malformed.into())
    }
}
