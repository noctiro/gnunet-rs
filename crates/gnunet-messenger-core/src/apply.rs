//! Actual bounded semantic application, member lineage and timer progression.
use crate::{
    archive::{CommittedRoomHistory, DetachedDeletion},
    engine::Core,
    graph::*,
    state::*,
    storage::RetainedBudget,
    *,
};
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;
#[cfg(feature = "alloc")]
use wire::padding;
use wire::{body::Body, envelope::Kind, message::Message};

mod membership;
mod routing;
mod timers;

#[derive(Default)]
struct AdvanceHistory<'turn, 'archive, 'index> {
    view: Option<&'turn CommittedRoomHistory<'archive, 'index>>,
    deletion: Option<&'turn mut Option<DetachedDeletion>>,
}

#[derive(Default)]
struct RoomTurn {
    work: usize,
    blocked: Option<Error>,
}

impl RoomTurn {
    fn retryable<T>(&mut self, result: Result<T, Error>) -> Result<Option<T>, Error> {
        match result {
            Err(error @ Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                self.blocked.get_or_insert(error);
                Ok(None)
            }
            result => result.map(Some),
        }
    }

    fn finish(self) -> Result<usize, Error> {
        match self.blocked {
            Some(error) if self.work == 0 => Err(error),
            _ => Ok(self.work),
        }
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Whether admitted vertices are queued for another bounded room turn.
    ///
    /// # Errors
    /// Rejects a stale or foreign room.
    pub fn has_ready_room_work(&self, room: Room<'id>) -> Result<bool, Error> {
        Ok(self.rooms.get(self.check_room(room)?)?.history.has_ready())
    }

    /// Perform a finite room turn and return the amount of local work consumed,
    /// including a partial scan of ready originals that need more capacity.
    /// A missing parent, signer or key stays parked until relevant input arrives.
    ///
    /// # Errors
    /// Rejects a stale room or an invalid transition. Capacity or backpressure
    /// preserves the original queued work and is returned if nothing else can
    /// proceed and the ready pass has no further candidate to try.
    pub fn advance(&mut self, room: Room<'id>, now: u64) -> Result<usize, Error> {
        self.advance_room(room, now, AdvanceHistory::default())
    }

    /// Advance SERVICE using parent facts from the native owner's pinned room
    /// history when an authenticated predecessor is absent from working state.
    /// The owner must retain the selected root for the duration of this call.
    ///
    /// # Errors
    /// Refuses client mode, a foreign room history or a history whose acceptance
    /// cursor is newer than the working room. Other errors match [`Self::advance`].
    pub fn advance_with_committed_history(
        &mut self,
        room: Room<'id>,
        now: u64,
        history: CommittedRoomHistory<'_, '_>,
    ) -> Result<usize, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        self.advance_room(
            room,
            now,
            AdvanceHistory {
                view: Some(&history),
                deletion: None,
            },
        )
    }

    /// Advance SERVICE against an exact committed directory, handing the owner
    /// at most one detached DELETE to prepare. The operation stops after that
    /// DELETE; further work must use the directory selected by its publication.
    ///
    /// # Errors
    /// Refuses client mode, a filled output slot and foreign or future history.
    /// If an error is returned after the slot is filled, the entire update must
    /// be discarded. A successful update commits the working checkpoint and
    /// the page replacement under one root before exposing either transition.
    pub fn advance_with_detached_deletion(
        &mut self,
        room: Room<'id>,
        now: u64,
        history: CommittedRoomHistory<'_, '_>,
        deletion: &mut Option<DetachedDeletion>,
    ) -> Result<usize, Error> {
        if self.mode != Mode::Service {
            return Err(Error::Permission);
        }
        if deletion.is_some() {
            return Err(Fault::WouldBlock.into());
        }
        self.advance_room(
            room,
            now,
            AdvanceHistory {
                view: Some(&history),
                deletion: Some(deletion),
            },
        )
    }

    fn advance_room(
        &mut self,
        room: Room<'id>,
        now: u64,
        mut archive: AdvanceHistory<'_, '_, '_>,
    ) -> Result<usize, Error> {
        let r = self.check_room(room)?;
        let history = archive.view;
        if let Some(history) = history {
            self.check_working_history(r, history)?;
        }
        let budget = self.remaining_bytes();
        self.rooms.get_mut(r)?.history.resume_ready_pass(budget);
        let mut turn = RoomTurn::default();
        #[cfg(feature = "alloc")]
        {
            turn.work += self.expire_epochs(r, now)?;
        }
        let epochs = history
            .map(CommittedRoomHistory::epochs)
            .unwrap_or_default();
        for _ in 0..self.limits.work_per_turn {
            if turn.retryable(self.refresh_epoch(r, epochs))? != Some(true) {
                break;
            }
            turn.work += 1;
        }
        let mut steps = 0;
        let mut postponed = 0;
        for _ in 0..self.limits.work_per_turn {
            #[cfg(feature = "alloc")]
            let prove = {
                let row = self.rooms.get_mut(r)?;
                row.frontier_validation_turn = !row.frontier_validation_turn;
                row.frontier_validation_turn
                    || !row.history.has_ready() && !row.derivation.pending()
            };
            #[cfg(feature = "alloc")]
            if prove && turn.retryable(self.advance_frontier_sync(r, now))? == Some(true) {
                steps += 1;
                continue;
            }
            #[cfg(feature = "alloc")]
            let derive = {
                let row = self.rooms.get_mut(r)?;
                row.derivation.scheduled(!row.history.has_ready())
            };
            #[cfg(feature = "alloc")]
            if derive && turn.retryable(self.derive_epoch_step(r))? == Some(true) {
                steps += 1;
                continue;
            }
            if !self.rooms.get(r)?.history.has_untried_ready()
                || turn.retryable(self.reserve_events(6))?.is_none()
            {
                break;
            }
            let slot = self
                .rooms
                .get_mut(r)?
                .history
                .dequeue()?
                .ok_or(Fault::Conflict)?;
            let node = self.rooms.get(r)?.history.get(slot)?;
            #[cfg(feature = "alloc")]
            let ciphertext = matches!(node.kind, Kind::PRIVATE | Kind::SECRET);
            if node.original_is_archived() {
                // Only settled bodies can leave resident storage, and they
                // cannot reenter the semantic work queue.
                return Err(Fault::Conflict.into());
            }
            let archived = node.origin.is_archived();
            if archived || node.phase == MessagePhase::Rejected || node.frame.is_none() {
                // These rows can gain graph facts from new parents without
                // replaying a restored, rejected or erased body.
                let complete = self.rooms.get(r)?.graph_complete(slot, history)?;
                let node = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                let changed = node.complete != complete && (archived || complete);
                node.complete = complete;
                let hash = node.hash;
                let phase = node.phase;
                self.rooms.get_mut(r)?.history.refresh_waiting(slot)?;
                if changed {
                    self.rooms.get_mut(r)?.queue_dependants(&hash)?;
                    if archived {
                        self.event(Event::MessageChanged(room, hash, phase))?;
                    }
                }
                steps += 1;
                continue;
            }
            let node = self.rooms.get_mut(r)?.history.get_mut(slot)?;
            let frame = node.frame.take().ok_or(Fault::Conflict)?;
            #[cfg(feature = "alloc")]
            let plain = node.plaintext.take();
            let working = match self.frames.checkout(frame) {
                Ok(working) => working,
                Err((error, frame)) => {
                    let row = self.rooms.get_mut(r)?;
                    let node = row.history.get_mut(slot)?;
                    node.frame = Some(frame);
                    #[cfg(feature = "alloc")]
                    {
                        node.plaintext = plain;
                    }
                    row.history.postpone_ready(slot)?;
                    turn.retryable::<()>(Err(error))?;
                    postponed += 1;
                    continue;
                }
            };
            let result = (|| {
                let node = self.rooms.get(r)?.history.get(slot)?;
                let message = node.decode_original(working.bytes())?;
                self.apply_one(
                    r,
                    slot,
                    message,
                    #[cfg(feature = "alloc")]
                    plain.as_ref(),
                    now,
                    &mut archive,
                )
            })();
            // Restore the exact original owners before handling every result.
            // No internal callback can substitute another frame or key owner.
            let frame = self.frames.checkin(working)?;
            let deleted = self.rooms.get(r)?.history.get(slot)?.phase == MessagePhase::Deleted;
            if deleted {
                let amount = frame.capacity();
                #[cfg(feature = "alloc")]
                let amount = amount + plain.as_ref().map_or(0, Plaintext::capacity);
                self.frames.remove(frame)?;
                self.release(amount)?;
            } else {
                let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                n.frame = Some(frame);
                #[cfg(feature = "alloc")]
                {
                    n.plaintext = plain;
                }
            }
            if archive.deletion.as_ref().is_some_and(|edit| edit.is_some()) {
                result?;
                let history = &mut self.rooms.get_mut(r)?.history;
                history.refresh_waiting(slot)?;
                history.restart_ready_pass();
                return Ok(turn.work + steps + 1);
            }
            match result {
                Ok(()) => {}
                Err(Error::Protocol(Fault::NotReady | Fault::NotFound)) => {
                    // Signature/causal completion is independent from a key or
                    // epoch needed to interpret this authenticated vertex.
                    // Its successors must not wait for an earlier epoch-key
                    // control that can itself depend on those successors.
                    let authenticated = self.rooms.get(r)?.history.get(slot)?.auth.is_some();
                    let complete =
                        authenticated && self.rooms.get(r)?.graph_complete(slot, history)?;
                    let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                    let changed = complete && !n.complete;
                    n.complete = complete;
                    let hash = n.hash;
                    let phase_changed = n.auth.is_some() && n.phase == MessagePhase::Ready;
                    if phase_changed {
                        n.phase = MessagePhase::AwaitingEpoch;
                    }
                    if changed {
                        self.rooms.get_mut(r)?.queue_dependants(&hash)?;
                    }
                    if phase_changed || changed {
                        self.event(Event::MessageChanged(
                            room,
                            hash,
                            self.rooms.get(r)?.history.get(slot)?.phase,
                        ))?;
                    }
                }
                Err(e @ Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                    let room = self.rooms.get_mut(r)?;
                    #[cfg(feature = "alloc")]
                    if ciphertext {
                        room.history.refresh_decryption(slot)?;
                    }
                    // Try the next original with the same work budget. The
                    // queue keeps the boundary across turns without spinning
                    // when every original in a pass is blocked.
                    room.history.postpone_ready(slot)?;
                    turn.retryable::<()>(Err(e))?;
                    postponed += 1;
                    continue;
                }
                Err(error) => {
                    let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                    n.phase = MessagePhase::Rejected;
                    n.resume_pending = false;
                    let hash = n.hash;
                    // A denied key/control transition cannot poison an actually
                    // authenticated outer DAG vertex. A failed body MAC grants
                    // no key, while later valid messages can still link to it.
                    let complete = self.rooms.get(r)?.graph_complete(slot, history)?;
                    let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                    let changed = complete && !n.complete;
                    n.complete = complete;
                    if !n.frontier_applied {
                        self.rooms.get_mut(r)?.update_frontier(slot, self.mode)?;
                    }
                    if changed {
                        self.rooms.get_mut(r)?.queue_dependants(&hash)?;
                    }
                    self.event(Event::Rejected(room, hash, error))?;
                }
            }
            #[cfg(feature = "alloc")]
            if ciphertext {
                self.rooms.get_mut(r)?.history.refresh_decryption(slot)?;
            }
            self.rooms.get_mut(r)?.history.refresh_waiting(slot)?;
            steps += 1;
        }
        // Completion is iterative, bounded and preserves the original session
        // generation while missing history is requested through its own source.
        turn.work += steps;
        let remaining = self
            .limits
            .work_per_turn
            .saturating_sub(steps + postponed)
            .max(1);
        for _ in 0..remaining {
            if !self.rooms.get(r)?.has_completion_work() {
                break;
            }
            if turn.retryable(self.reserve_events(1))?.is_none() {
                break;
            }
            let Some(completed) = turn.retryable(self.completion_step(r, history))? else {
                break;
            };
            turn.work += 1;
            if let Some(s) = completed {
                self.event(Event::MemberChanged(
                    self.member_id(r, s),
                    SessionPhase::Completed,
                ))?;
            }
        }
        let result = self.run_timers(r, now, &mut turn.work);
        turn.retryable(result)?;
        let budget = self.remaining_bytes();
        let history = &mut self.rooms.get_mut(r)?.history;
        if turn.work == 0 && postponed != 0 && history.has_untried_ready() {
            history.pause_ready_pass(budget);
            turn.work = postponed;
        } else {
            // Real work can release resources. After a fully blocked pass,
            // the next external wake also gets a fresh try.
            history.restart_ready_pass();
        }
        turn.finish()
    }

    /// A committed cut may free both per-room slots and the shared budget.
    pub(crate) fn restart_ready_passes(&mut self) {
        for (_, room) in self.rooms.iter_mut() {
            room.history.restart_ready_pass();
        }
    }

    fn apply_one(
        &mut self,
        r: Slot,
        slot: Slot,
        message: Message<'_>,
        #[cfg(feature = "alloc")] plain: Option<&Plaintext>,
        now: u64,
        archive: &mut AdvanceHistory<'_, '_, '_>,
    ) -> Result<(), Error> {
        let history = archive.view;
        let (source, meta, hash, was_applied) = {
            let n = self.rooms.get(r)?.history.get(slot)?;
            (
                n.origin.require_live(self.instance)?,
                n.meta,
                n.hash,
                n.semantic_applied,
            )
        };
        let previous = self.rooms.get(r)?.history.get(slot)?.auth;
        let auth = if let Some(auth) = previous {
            auth
        } else {
            let original = crypto::signature::HashedMessage::new(message);
            if original.digest() != &hash {
                return Err(Fault::Authentication.into());
            }
            let Some(auth) = self.authenticate(source, &original, meta)? else {
                self.rooms.get_mut(r)?.history.get_mut(slot)?.phase = MessagePhase::AwaitingSender;
                return Err(Fault::NotReady.into());
            };
            self.rooms
                .get(r)?
                .history
                .get(slot)?
                .layout
                .check_signer(auth.public, auth.peer)?;
            auth
        };
        if self.mode == Mode::Service {
            self.register_service_ingress(r, slot, auth, history)?;
        }
        if previous.is_none() {
            let historical = auth
                .session
                .and_then(|at| self.rooms.get(r).ok()?.sessions.get(at).ok())
                .is_some_and(|session| session.archived);
            let room = self.rooms.get_mut(r)?;
            let node = room.history.get_mut(slot)?;
            node.auth = Some(auth);
            node.resume_pending = historical;
            room.history.refresh_discourse(slot)?;
        }
        if self.mode.is_client() && self.rooms.get(r)?.history.get(slot)?.sequence == 0 {
            let room = self.rooms.get_mut(r)?;
            room.sequence = room.sequence.checked_add(1).ok_or(Fault::Overflow)?;
            room.history.get_mut(slot)?.sequence = room.sequence;
        }
        #[cfg(feature = "alloc")]
        self.wake_frontier_sync(r)?;
        // The authenticated outer DAG is independent of routing, epoch and
        // decryption prerequisites for the body.
        if !self.rooms.get(r)?.history.get(slot)?.frontier_applied {
            self.rooms.get_mut(r)?.update_frontier(slot, self.mode)?;
        }
        self.resolve_missing(r, &hash)?;
        let (parents, origin) = {
            let n = self.rooms.get(r)?.history.get(slot)?;
            (n.parents, n.origin.require_live(self.instance)?)
        };
        for p in parents {
            self.note_dependency_in(r, p, origin, history)?;
        }
        if self.rooms.get(r)?.history.get(slot)?.resume_pending
            && !self.rebind_historical(r, slot, history)?
        {
            return Err(Fault::NotReady.into());
        }
        if !was_applied && !self.rooms.get(r)?.history.get(slot)?.semantic_applied {
            let body = message.body();
            #[cfg(feature = "alloc")]
            let body = plain.map(Plaintext::body).transpose()?.unwrap_or(body);
            #[cfg(feature = "alloc")]
            if matches!(message.header().kind, Kind::PRIVATE | Kind::SECRET)
                && plain.is_none()
                && self.mode.is_client()
            {
                // AEAD/inner semantics can wait for a recipient key without
                // blocking this valid signed outer vertex in the room DAG.
                let complete = self.rooms.get(r)?.graph_complete(slot, history)?;
                let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                let changed = complete && !n.complete;
                let phase_changed = n.phase != MessagePhase::AwaitingEpoch;
                n.complete = complete;
                n.phase = MessagePhase::AwaitingEpoch;
                let hash = n.hash;
                if changed {
                    self.rooms.get_mut(r)?.queue_dependants(&hash)?;
                }
                if phase_changed || changed {
                    self.event(Event::MessageChanged(
                        self.event_room(r),
                        hash,
                        MessagePhase::AwaitingEpoch,
                    ))?;
                }
                return Ok(());
            }
            self.rooms.get_mut(r)?.history.get_mut(slot)?.references =
                crate::ingest::references(body);
            if !(self.mode == Mode::Service
                && matches!(
                    body.kind(),
                    Kind::PRIVATE
                        | Kind::SECRET
                        | Kind::TRANSCRIPT
                        | Kind::ANNOUNCEMENT
                        | Kind::APPEAL
                        | Kind::ACCESS
                        | Kind::REVOLUTION
                        | Kind::GROUP
                        | Kind::AUTHORIZATION
                ))
            {
                if session_bound(body.kind()) && self.member_effect_is_blocked(r, slot)? {
                    return Err(Fault::WouldBlock.into());
                }
                self.apply_body(r, slot, message, body, now, archive)?;
            }
            if session_bound(body.kind())
                && let Some(s) = self
                    .rooms
                    .get(r)?
                    .history
                    .get(slot)?
                    .auth
                    .and_then(|a| a.session)
            {
                let hash = self.rooms.get(r)?.history.get(slot)?.hash;
                let session = self.rooms.get_mut(r)?.sessions.get_mut(s)?;
                session.last_bound = hash;
            }
            {
                let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
                n.semantic_applied = true;
                n.semantic_kind = body.kind();
            }
        }
        let complete = self.rooms.get(r)?.graph_complete(slot, history)?;
        let own_epoch_ready = {
            let row = self.rooms.get(r)?;
            let n = row.history.get(slot)?;
            !epoch_kind(n.kind)
                || row
                    .find_epoch(&n.hash)
                    .and_then(|e| row.epochs.get(e).ok())
                    .is_some_and(EpochRow::is_complete)
        };
        let (changed, hash) = {
            let n = self.rooms.get_mut(r)?.history.get_mut(slot)?;
            let changed = complete && !n.complete;
            n.complete = complete;
            if n.phase != MessagePhase::Deleted {
                n.phase = if !own_epoch_ready {
                    MessagePhase::AwaitingEpoch
                } else if complete {
                    MessagePhase::Applied
                } else {
                    MessagePhase::AwaitingParents
                };
            }
            (changed, n.hash)
        };
        if changed || !was_applied {
            self.rooms.get_mut(r)?.queue_dependants(&hash)?;
        }
        if !was_applied || changed {
            let phase = self.rooms.get(r)?.history.get(slot)?.phase;
            self.event(Event::MessageChanged(self.event_room(r), hash, phase))?;
        }
        Ok(())
    }

    fn member_effect_is_blocked(&self, room: Slot, at: Slot) -> Result<bool, Error> {
        let history = &self.rooms.get(room)?.history;
        let current = history.get(at)?;
        let signer = current.auth.ok_or(Fault::Authentication)?;
        for pending in history.postponed() {
            let pending = pending?;
            if pending.semantic_applied {
                continue;
            }
            let kind = pending.kind;
            #[cfg(feature = "alloc")]
            let kind = pending
                .plaintext
                .as_ref()
                .map(Plaintext::body)
                .transpose()?
                .map_or(kind, |body| body.kind());
            if !session_bound(kind) {
                continue;
            }
            if current.parents.contains(&pending.hash)
                || pending
                    .auth
                    .is_some_and(|before| match (before.owner, signer.owner) {
                        (Some(first), Some(next)) => first.contact == next.contact,
                        // A JOIN has verified its key but owns no working member yet.
                        _ => before.public == signer.public && signer.public != self.anonymous,
                    })
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn apply_body(
        &mut self,
        r: Slot,
        slot: Slot,
        outer: Message<'_>,
        body: Body<'_>,
        now: u64,
        archive: &mut AdvanceHistory<'_, '_, '_>,
    ) -> Result<(), Error> {
        let history = archive.view;
        let epochs = history
            .map(CommittedRoomHistory::epochs)
            .unwrap_or_default();
        let node = self.rooms.get(r)?.history.get(slot)?;
        let auth = node.auth.ok_or(Fault::Authentication)?;
        let hash = node.hash;
        match body {
            Body::Join {
                public_key,
                hpke_key,
                epoch,
            } => self.apply_join(
                r,
                slot,
                membership::JoinMembership {
                    id: *outer.header().sender_id,
                    parent: *epoch,
                    public: *public_key.as_bytes(),
                    hpke: *hpke_key.as_bytes(),
                },
                epochs,
            )?,
            Body::Leave { epoch } => {
                let session = auth.session.ok_or(Fault::Authentication)?;
                let contact = auth.owner.ok_or(Fault::Authentication)?.contact;
                let room = self.rooms.get(r)?;
                if *epoch != [0; 64]
                    && room.find_epoch(epoch).is_none()
                    && epochs.find(epoch)?.is_none()
                {
                    self.note_dependency(
                        r,
                        *epoch,
                        self.rooms
                            .get(r)?
                            .history
                            .get(slot)?
                            .origin
                            .require_live(self.instance)?,
                    )?;
                    return Err(Fault::NotReady.into());
                }
                if !room
                    .completed_member_set(epoch, epochs)?
                    .contacts()
                    .any(|member| member == contact)
                {
                    return Err(Error::Permission);
                }
                self.epoch_message(r, slot, body, epochs)?;
                let s = self.rooms.get_mut(r)?.sessions.get_mut(session)?;
                s.phase = SessionPhase::Closing;
                s.last_bound = hash;
                if Some(s.public) == self.rooms.get(r)?.local_public {
                    self.rooms.get_mut(r)?.joined = false;
                }
                self.rooms.get_mut(r)?.schedule_completion(session)?;
                self.event(Event::MemberChanged(
                    self.member_id(r, session),
                    SessionPhase::Closing,
                ))?;
            }
            Body::Key {
                public_key,
                hpke_key,
            } => self.switch_session(
                r,
                slot,
                membership::SessionChange::Key {
                    public: *public_key.as_bytes(),
                    hpke: *hpke_key.as_bytes(),
                },
                history,
            )?,
            Body::Id { id } => {
                self.switch_session(r, slot, membership::SessionChange::Id(*id), history)?
            }
            Body::Name { name } => {
                let contact = auth.owner.ok_or(Fault::Authentication)?.contact;
                self.replace_contact_name(contact, name.content().expose())?;
                if let Some(s) = auth.session {
                    self.rooms.get_mut(r)?.sessions.get_mut(s)?.last_bound = hash;
                }
                self.event(Event::ContactChanged(self.contact_id(contact)))?;
            }
            Body::Info { version } => {
                if version != wire::VERSION {
                    return Err(Fault::Unsupported.into());
                }
            }
            Body::Peer { peer } => {
                if auth.peer != Some(*peer) {
                    return Err(Error::Permission);
                }
                if self.mode != Mode::Service || !node.requested {
                    let sequence = NonZeroU64::new(node.sequence).ok_or(Fault::Conflict)?;
                    self.rooms
                        .get_mut(r)?
                        .queues
                        .peers
                        .announce(*peer, PeerAnnouncement { hash, sequence })?;
                }
            }
            Body::Miss { peer } => {
                if self.mode == Mode::Service && node.requested {
                    return self.recover_peer_withdrawal(r, slot, peer, history);
                }
                let remote = self.mode == Mode::Service
                    && node.origin.is_first_received()
                    && matches!(node.origin.provenance().role, SourceRole::Peer(origin)
                        if self.local_peer != Some(origin))
                    && auth
                        .peer
                        .is_some_and(|signer| self.local_peer != Some(signer));
                let peers = &mut self.rooms.get_mut(r)?.queues.peers;
                let members_before =
                    remote.then(|| peers.iter().filter(|p| p.is_announced()).count());
                peers.remove(peer);
                if let Some(members_before) = members_before {
                    self.event(Event::ServicePeerMiss {
                        room: self.event_room(r),
                        members_before,
                    })?;
                }
            }
            Body::Merge { .. } => self.epoch_message(r, slot, body, epochs)?,
            Body::Request { .. } => {
                if auth.session.is_none() {
                    return Err(Error::Permission);
                }
                // The request authorizes its native owner's bounded history
                // exchange. It creates neither a graph dependency nor a GET.
            }
            Body::Deletion {
                hash: target,
                delay,
            } => {
                if delay.as_micros() == u64::MAX {
                    return Err(Fault::InvalidInput.into());
                }
                let session = auth.session.ok_or(Fault::Authentication)?;
                let room = self.rooms.get(r)?;
                let origin = room.history.get(slot)?;
                // The actual timeout helper caps remaining delay at 60s. Keep
                // that observable policy, using checked absolute arithmetic.
                let due = origin
                    .timestamp
                    .saturating_add(delay.as_micros())
                    .min(now.saturating_add(60_000_000));
                let session = room.sessions.get(session)?;
                if let Some(target_slot) = room.find_node(target) {
                    let target_node = room.history.get(target_slot)?;
                    if epoch_kind(target_node.kind) || !owns(session, target_node) {
                        return Err(Error::Permission);
                    }
                    if target_node.phase != MessagePhase::Deleted {
                        self.rooms
                            .get_mut(r)?
                            .history
                            .schedule_deletion(target_slot, due, hash)?;
                    }
                } else {
                    let found = match history {
                        Some(history) => history.stage_detached_deletion(
                            target,
                            session,
                            due,
                            hash,
                            now,
                            |mutation| {
                                *archive.deletion.as_deref_mut().ok_or(Fault::WouldBlock)? =
                                    Some(mutation);
                                Ok(())
                            },
                        )?,
                        None => false,
                    };
                    if !found {
                        let source = origin.origin.require_live(self.instance)?;
                        self.note_dependency(r, *target, source)?;
                        return Err(Fault::NotReady.into());
                    }
                }
            }
            Body::Connection { amount, flags } => {
                let peer = auth.peer.ok_or(Fault::Authentication)?;
                if self.mode != Mode::Service || !node.requested {
                    self.rooms
                        .get_mut(r)?
                        .queues
                        .peers
                        .record_connection(&peer, ServiceConnection { amount, flags });
                }
            }
            Body::Subscription {
                discourse,
                time,
                flags,
            } => self.apply_subscription(r, slot, *discourse, time.as_micros(), flags)?,
            Body::Talk { discourse, .. } => {
                if self.mode == Mode::Service {
                    let timestamp = self.rooms.get(r)?.history.get(slot)?.timestamp;
                    if timestamp < self.rooms.get(r)?.discourse_cutoff(discourse) {
                        // The original frame is currently borrowed by advance;
                        // mark deletion and let its owner erase it on restoration.
                        let erased =
                            self.rooms
                                .get_mut(r)?
                                .erase_message(&mut self.frames, slot, None)?;
                        self.release(erased)?;
                    }
                }
            }
            #[cfg(feature = "alloc")]
            Body::Transcript {
                hash: original,
                recipient_key,
                data,
            } => {
                if !self.rooms.get(r)?.history.get(slot)?.local_sent {
                    return Err(Error::Permission);
                }
                let inner_layout = self
                    .rooms
                    .get(r)?
                    .history
                    .get(slot)?
                    .transcript_layout
                    .ok_or(Fault::NotReady)?;
                let checked = crypto::signature::decode_short_with_profiles(
                    data.expose(),
                    inner_layout.body,
                    inner_layout.padding,
                    padding::Decode::Absent,
                )?;
                if !crypto::message::permits_private(checked.short().body().kind()) {
                    return Err(Fault::Malformed.into());
                }
                let target = self
                    .rooms
                    .get(r)?
                    .find_node(original)
                    .ok_or(Fault::NotReady)?;
                let t = self.rooms.get(r)?.history.get(target)?;
                let transcript_owner = auth.owner.ok_or(Fault::Authentication)?;
                let original_owner = t.auth.and_then(|a| a.owner).ok_or(Fault::Authentication)?;
                if !t.local_sent
                    || !transcript_owner.covers(original_owner)
                    || t.phase == MessagePhase::Deleted
                {
                    return Err(Error::Permission);
                }
                if t.recipient
                    .as_ref()
                    .and_then(RecipientAttribution::public_key)
                    .or(t.private_recipient.as_ref())
                    .is_some_and(|original| original != recipient_key.as_bytes())
                {
                    return Err(Error::AttributionConflict);
                }
                let plain = Plaintext::new(
                    OwnedBytes::copy_from(data.expose())?,
                    inner_layout,
                    padding::Decode::Absent,
                );
                self.charge(plain.capacity())?;
                let target = self.rooms.get_mut(r)?.history.get_mut(target)?;
                let old = target.plaintext.replace(plain);
                target.transcript = Some(hash);
                target.private_recipient = Some(*recipient_key.as_bytes());
                if target.recipient.is_none() {
                    target.recipient =
                        Some(RecipientAttribution::transcript(*recipient_key.as_bytes()));
                }
                if let Some(old) = old {
                    self.release(old.capacity())?;
                }
                let target_slot = target_slot(self.rooms.get(r)?, original)?;
                self.rooms.get_mut(r)?.history.enqueue(target_slot)?;
            }
            #[cfg(feature = "alloc")]
            Body::Announcement { .. }
            | Body::Appeal { .. }
            | Body::Access { .. }
            | Body::Revolution { .. }
            | Body::Group { .. }
            | Body::Authorization { .. } => self.epoch_control(r, slot, outer, now)?,
            #[cfg(not(feature = "alloc"))]
            Body::Announcement { .. }
            | Body::Appeal { .. }
            | Body::Access { .. }
            | Body::Revolution { .. }
            | Body::Group { .. }
            | Body::Authorization { .. }
            | Body::Transcript { .. } => {}
            // Service stores authentic ciphertext without possessing client
            // recipient/epoch keys. Applications retain the exact typed bytes.
            Body::Private { .. }
            | Body::Secret { .. }
            | Body::Invite { .. }
            | Body::Text { .. }
            | Body::File { .. }
            | Body::Ticket { .. }
            | Body::Tag { .. } => {}
        }
        Ok(())
    }
    pub(crate) fn wake_senders(&mut self, r: Slot) -> Result<(), Error> {
        self.rooms.get_mut(r)?.history.wake_senders()
    }
    fn apply_subscription(
        &mut self,
        r: Slot,
        node: Slot,
        discourse: ShortHash,
        duration: u64,
        flags: u32,
    ) -> Result<(), Error> {
        let n = self.rooms.get(r)?.history.get(node)?;
        let owner = n.auth.and_then(|a| a.owner).ok_or(Fault::Authentication)?;
        let start = n.timestamp;
        let end = if flags & 1 != 0 {
            start
        } else {
            start.saturating_add(duration)
        };
        let local = n.local_sent;
        let row = self.rooms.get_mut(r)?;
        let existing = row.subscriptions.iter().find_map(|(s, x)| {
            (x.lineage == owner.session.lineage() && x.discourse == discourse).then_some(s)
        });
        let keep_alive = flags & 2 != 0 && flags & 1 == 0 && local;
        let renew_at = (keep_alive && duration != u64::MAX)
            .then_some(start.saturating_add(duration / 10 * 9 + (duration % 10) * 9 / 10));
        let previous = match existing {
            Some(slot) => Some(row.subscriptions.get_mut(slot)?),
            None => None,
        };
        if previous.as_ref().is_some_and(|old| end < old.start) {
            return Ok(());
        }
        let event = self.events.vacant()?;
        if let Some(old) = previous {
            old.start = old.start.min(start);
            old.end = end;
            old.keep_alive = keep_alive;
            old.duration = duration;
            old.renew_at = renew_at;
            old.renew_operation = None;
        } else {
            let mut budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
            row.subscriptions.admit(
                Subscription {
                    contact: owner.contact,
                    discourse,
                    lineage: owner.session.lineage(),
                    start,
                    end,
                    keep_alive,
                    duration,
                    renew_at,
                    renew_operation: None,
                },
                &mut budget,
            )?;
        }
        event.insert(QueuedEvent::SubscriptionChanged(
            r,
            owner.contact,
            discourse,
        ));
        Ok(())
    }
    pub(crate) fn note_dependency(
        &mut self,
        r: Slot,
        hash: Hash,
        source: Source<'id>,
    ) -> Result<(), Error> {
        self.note_dependency_in(r, hash, source, None)
    }
    fn note_dependency_in(
        &mut self,
        r: Slot,
        hash: Hash,
        source: Source<'id>,
        history: Option<&CommittedRoomHistory<'_, '_>>,
    ) -> Result<(), Error> {
        // A historical original may already have stopped. Keep its generation
        // so the missing row can be retired without transferring it to a new source.
        if source.core != self.instance || source.room != r {
            return Err(Fault::StaleGeneration.into());
        }
        if hash == [0; 64] || self.rooms.get(r)?.find_node(&hash).is_some() {
            return Ok(());
        }
        if let Some(history) = history
            && history.detached_parent(&hash)?.is_some()
        {
            return Ok(());
        }
        if self
            .rooms
            .get(r)?
            .missing
            .iter()
            .any(|(_, m)| m.hash == hash && m.source == source.slot)
        {
            // Its original admission deadline and actual absence are retained.
            return Ok(());
        }
        let event = self.events.vacant()?;
        let mut budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        self.rooms.get_mut(r)?.missing.admit(
            MissingRow {
                hash,
                source: source.slot,
                #[cfg(feature = "alloc")]
                operation: None,
                retry_at: 0,
                absent: false,
            },
            &mut budget,
        )?;
        event.insert(QueuedEvent::Missing(r, hash));
        Ok(())
    }
    pub(crate) fn resolve_missing(&mut self, r: Slot, hash: &Hash) -> Result<(), Error> {
        let row = self.rooms.get_mut(r)?;
        #[cfg(feature = "alloc")]
        let mut resolved = false;
        for index in 0..row.missing.backed_slots() {
            if let Some(slot) = row.missing.slot_at(index)
                && row.missing.get(slot)?.hash == *hash
            {
                row.missing.remove(slot)?;
                #[cfg(feature = "alloc")]
                {
                    resolved = true;
                }
            }
        }
        #[cfg(feature = "alloc")]
        if resolved {
            row.derivation.arm();
        }
        Ok(())
    }
    /// Acknowledge a real absence/lost original source to free only its logical
    /// retrieval row. This never cancels or moves an outstanding wire operation.
    pub fn retire_missing(
        &mut self,
        room: Room<'id>,
        hash: &Hash,
        source: Source<'id>,
    ) -> Result<(), Error> {
        let r = self.check_room(room)?;
        if source.core != self.instance || source.room != r {
            return Err(Fault::NotFound.into());
        }
        let slot = self
            .rooms
            .get(r)?
            .missing
            .iter()
            .find_map(|(s, m)| (m.hash == *hash && m.source == source.slot).then_some(s))
            .ok_or(Fault::NotFound)?;
        let m = self.rooms.get(r)?.missing.get(slot)?;
        if !m.absent
            && self.check_source(source).is_ok()
            && self.rooms.get(r)?.find_node(hash).is_none()
        {
            return Err(Fault::NotReady.into());
        }
        self.rooms.get_mut(r)?.missing.remove(slot)?;
        Ok(())
    }
}
#[cfg(feature = "alloc")]
fn target_slot(room: &RoomRow, hash: &Hash) -> Result<Slot, Error> {
    room.find_node(hash).ok_or(Fault::NotFound.into())
}

#[cfg(all(test, feature = "alloc"))]
mod join_tests;

#[cfg(all(test, feature = "alloc"))]
mod subscription_tests {
    use super::*;
    use crate::model::{node, structural_core};

    #[test]
    fn forever_timer_and_local_pause_preserve_the_signed_interval() -> Result<(), Error> {
        let mut instance = Instance::new();
        let mut core = structural_core(&mut instance)?;
        let room = core.room([1; 64], None)?;
        let source = core.attach_source(
            room,
            SourceRole::Client,
            wire::padding::Decode::Absent,
            None,
        )?;
        let mut original = node(core.instance, 1, 0, 1, 1, 1)?;
        original.local_sent = true;
        original.timestamp = 5;
        let first = core.rooms.get_mut(room.slot)?.insert_node(original)?;
        while core.pop_event().is_some() {}
        let before = core.charged_bytes();
        let exact = before + core::mem::size_of::<SubscriptionCell>();
        core.limits.total_bytes = exact - 1;
        assert_eq!(
            core.apply_subscription(room.slot, first, [7; 32], u64::MAX, 2),
            Err(Fault::Capacity.into())
        );
        assert!(
            !core
                .rooms
                .get(room.slot)?
                .subscription_covers(1, &[7; 32], 5)
        );
        assert!(core.pop_event().is_none());
        assert_eq!(core.charged_bytes(), before);

        core.limits.total_bytes = exact;
        core.apply_subscription(room.slot, first, [7; 32], u64::MAX, 2)?;
        assert_eq!(core.charged_bytes(), exact);
        let (_, interval) = core
            .rooms
            .get(room.slot)?
            .subscriptions
            .iter()
            .next()
            .ok_or(Fault::NotFound)?;
        assert!(interval.keep_alive && interval.renew_at.is_none());
        assert_eq!(interval.end, u64::MAX);
        assert_eq!(core.next_deadline(room)?, None);

        let mut finite = node(core.instance, 2, 1, 1, 1, 2)?;
        finite.local_sent = true;
        finite.timestamp = 10;
        let second = core.rooms.get_mut(room.slot)?.insert_node(finite)?;
        core.apply_subscription(room.slot, second, [7; 32], u64::MAX - 1, 2)?;
        assert_eq!(core.charged_bytes(), exact);
        let (_, interval) = core
            .rooms
            .get(room.slot)?
            .subscriptions
            .iter()
            .next()
            .ok_or(Fault::NotFound)?;
        assert_eq!(interval.end, u64::MAX);
        assert!(interval.renew_at.is_some()); // finite duration, even with saturated end
        let signed_interval = (interval.start, interval.end);
        let operations = core.operations(room)?.count();
        core.pause_subscription_renewals(source)?;
        let (_, interval) = core
            .rooms
            .get(room.slot)?
            .subscriptions
            .iter()
            .next()
            .ok_or(Fault::NotFound)?;
        assert_eq!((interval.start, interval.end), signed_interval);
        assert!(interval.renew_at.is_none());
        assert_eq!(core.operations(room)?.count(), operations);
        Ok(())
    }
}
