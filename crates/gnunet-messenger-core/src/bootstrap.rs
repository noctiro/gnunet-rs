//! A fresh signed JOIN may introduce this source before its inherited history
//! is available. Its echo grants no epoch/key or ordinary-message authority.
use crate::{engine::Core, state::*, *};
use gnunet_types::Error as Fault;
use wire::{body::Body, envelope::Kind};

/// An authenticated echo for the exact original JOIN, prepared in the RECEIVE turn.
pub(crate) struct PreparedBootstrapEcho<'id> {
    source: Source<'id>,
    slot: Slot,
    completion: Option<JoinReceipt>,
}

impl PreparedBootstrapEcho<'_> {
    pub(crate) const fn completes(&self) -> bool {
        self.completion.is_some()
    }
}

struct JoinReceipt {
    public: PublicKey,
    sender: ShortHash,
    semantic_applied: bool,
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Actual active membership for this exact initialized physical source.
    /// Another source with the same public/member ID cannot clear its JOIN debt.
    pub fn source_joined(&self, source: Source<'id>) -> Result<bool, Error> {
        self.check_source(source)?;
        let room = self.rooms.get(source.room)?;
        let native = room.sources.get(source.slot)?;
        Ok(native.role == SourceRole::Client
            && native.create_written
            && !native.join_required
            && room.sessions.iter().any(|(_, session)| {
                session.phase == SessionPhase::Active
                    && Some(session.public) == native.public
                    && Some(session.id) == native.member_id
            }))
    }
    /// Whether this exact source's original whole-written JOIN has an actual
    /// matching authenticated echo. Causal/epoch completeness is independent:
    /// the owner may now request the missing history needed to prove its cursor.
    /// This is no server-membership ACK and grants no key or ordinary send.
    pub fn bootstrap_join_observed(
        &self,
        source: Source<'id>,
        operation: Operation<'id>,
    ) -> Result<bool, Error> {
        self.check_source(source)?;
        if operation.core != self.instance || operation.room != source.room {
            return Err(Fault::StaleGeneration.into());
        }
        let room = self.rooms.get(source.room)?;
        let native = room.sources.get(source.slot)?;
        let original = room.operations.get(operation.slot)?;
        if original.binding.source != source.slot || original.signed_kind != Some(Kind::JOIN) {
            return Err(Error::AttributionConflict);
        }
        let Job::Wire {
            purpose: NativePurpose::Send,
            length,
            ..
        } = original.job
        else {
            return Ok(false);
        };
        if native.join_required
            || !original.join_echo
            || original.written != length
            || original.phase != OperationPhase::Complete
        {
            return Ok(false);
        }
        let Some(slot) = room.find_node(&original.binding.message) else {
            return Ok(false);
        };
        let node = room.history.get(slot)?;
        let Some(auth) = node.auth else {
            return Ok(false);
        };
        let message = node.message(&self.frames)?;
        let Body::Join { public_key, .. } = message.body() else {
            return Err(Error::AttributionConflict);
        };
        if !native.create_written
            || native.role != SourceRole::Client
            || native.public != Some(auth.public)
            || public_key.as_bytes() != &auth.public
            || native.member_id.as_ref() != Some(message.header().sender_id)
        {
            return Err(Error::AttributionConflict);
        }
        Ok(true)
    }
    /// Validate the echo and, for a whole-written JOIN, prepare its completion
    /// before RECEIVE publishes any changes. A duplicate keeps the receipt of
    /// the retained node; a fresh admission starts with unapplied semantics.
    pub(crate) fn prepare_bootstrap_echo(
        &self,
        source: Source<'id>,
        hash: &Hash,
        public: PublicKey,
        sender: ShortHash,
        retained: Option<Slot>,
    ) -> Result<Option<PreparedBootstrapEcho<'id>>, Error> {
        let room = self.rooms.get(source.room)?;
        let native = room.sources.get(source.slot)?;
        let Some(slot) = native.join_operation else {
            return Ok(None);
        };
        let original = room.operations.get(slot)?;
        let Job::Wire {
            purpose: NativePurpose::Send,
            length,
            ..
        } = original.job
        else {
            return Ok(None);
        };
        if original.binding.source != source.slot
            || original.binding.message != *hash
            || original.signed_kind != Some(Kind::JOIN)
            || !matches!(
                original.phase,
                OperationPhase::Taken | OperationPhase::Written
            )
        {
            return Ok(None);
        }
        if native.public != Some(public) || native.member_id != Some(sender) {
            return Err(Error::AttributionConflict);
        }
        let completion = if original.phase == OperationPhase::Written && original.written == length
        {
            Some(if let Some(retained) = retained {
                self.retained_join_receipt(room.history.get(retained)?)?
            } else {
                JoinReceipt {
                    public,
                    sender,
                    semantic_applied: false,
                }
            })
        } else {
            None
        };
        Ok(Some(PreparedBootstrapEcho {
            source,
            slot,
            completion,
        }))
    }

    /// Record the original echo after its frame has been admitted. An echo
    /// before the whole write leaves completion to the later write callback.
    pub(crate) fn apply_bootstrap_echo(
        &mut self,
        echo: PreparedBootstrapEcho<'id>,
    ) -> Result<(), Error> {
        self.rooms
            .get_mut(echo.source.room)?
            .operations
            .get_mut(echo.slot)?
            .join_echo = true;
        if let Some(receipt) = echo.completion {
            self.complete_bootstrap_join(echo.source, echo.slot, receipt)?;
        }
        Ok(())
    }
    /// Reconcile the two original facts in either callback order. The retained
    /// node keeps its historical source; only the exact current JOIN owner can
    /// settle this source's initialization debt.
    pub(crate) fn finish_bootstrap_join(
        &mut self,
        source: Source<'id>,
        slot: Slot,
    ) -> Result<(), Error> {
        self.check_source(source)?;
        let room = self.rooms.get(source.room)?;
        let original = room.operations.get(slot)?;
        let Job::Wire {
            purpose: NativePurpose::Send,
            length,
            ..
        } = original.job
        else {
            return Err(Fault::Conflict.into());
        };
        if original.binding.source != source.slot || original.signed_kind != Some(Kind::JOIN) {
            return Err(Error::AttributionConflict);
        }
        if !original.join_echo
            || original.written != length
            || original.phase != OperationPhase::Written
        {
            return Ok(());
        }
        let node = room.history.get(
            room.find_node(&original.binding.message)
                .ok_or(Fault::NotReady)?,
        )?;
        let receipt = self.retained_join_receipt(node)?;
        self.complete_bootstrap_join(source, slot, receipt)
    }

    fn retained_join_receipt(&self, node: &Node) -> Result<JoinReceipt, Error> {
        let auth = node.auth.ok_or(Fault::Authentication)?;
        let message = node.message(&self.frames)?;
        let Body::Join { public_key, .. } = message.body() else {
            return Err(Error::AttributionConflict);
        };
        if public_key.as_bytes() != &auth.public {
            return Err(Error::AttributionConflict);
        }
        Ok(JoinReceipt {
            public: auth.public,
            sender: *message.header().sender_id,
            semantic_applied: node.semantic_applied,
        })
    }

    fn complete_bootstrap_join(
        &mut self,
        source: Source<'id>,
        slot: Slot,
        receipt: JoinReceipt,
    ) -> Result<(), Error> {
        self.finish_wire(source, slot)?;
        let room = self.rooms.get_mut(source.room)?;
        let native = room.sources.get_mut(source.slot)?;
        if native.join_operation == Some(slot)
            && native.role == SourceRole::Client
            && native.create_written
            && native.public == Some(receipt.public)
            && native.member_id == Some(receipt.sender)
        {
            native.join_required = false;
            if receipt.semantic_applied
                && room.local_public == Some(receipt.public)
                && room.local_id == Some(receipt.sender)
            {
                room.joined = true;
            }
        }
        Ok(())
    }
    pub(crate) fn check_bootstrap_position(
        &self,
        source: Source<'id>,
        public: PublicKey,
        sender: ShortHash,
        body: Body<'_>,
        position: &crate::outgoing::SigningPosition,
    ) -> Result<(), Error> {
        let Body::Join {
            public_key, epoch, ..
        } = body
        else {
            return Err(Error::Permission);
        };
        let room = self.rooms.get(source.room)?;
        let native = room.sources.get(source.slot)?;
        if self.mode != Mode::Client
            || self.source_joined(source)?
            || !matches!(room.phase, RoomPhase::Open | RoomPhase::Entered)
            || native.role != SourceRole::Client
            || !native.create_written
            || native.public != Some(public)
            || native.member_id != Some(sender)
            || room.local_public != Some(public)
            || public_key.as_bytes() != &public
            || *epoch != room.current_epoch
            || position.epoch != room.current_epoch
            || position.previous != room.last_message
        {
            return Err(Error::Permission);
        }
        Ok(())
    }
}
