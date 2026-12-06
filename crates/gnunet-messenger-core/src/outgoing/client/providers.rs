//! Client key-provider jobs and checked epoch record access.

use crate::{
    engine::{Core, SHARED_KEY_COMPLETION_EVENTS},
    operation::OperationDraft,
    state::*,
    *,
};
use gnunet_types::Error as Fault;
use wire::body::Body;

enum KeyGeneration {
    Shared { identifier: ShortHash },
    Ephemeral { valid_until: u64 },
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    fn key_operation(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        epoch: Hash,
        generation: KeyGeneration,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.local_sender(source, member)?;
        self.reserve_events(2)?;
        if now >= deadline || deadline == u64::MAX {
            return Err(Fault::InvalidInput.into());
        }
        let row = self.rooms.get(source.room)?;
        let m = row.sessions.get(member.slot)?;
        let contact = m.contact;
        let es = row.find_epoch(&epoch).ok_or(Fault::NotReady)?;
        let e = row.epochs.get(es)?;
        if m.phase != SessionPhase::Active
            || !self.contacts.get(m.contact)?.local
            || !e.is_complete()
            || !row.epoch_has_member(e, m.contact)
            || row.local_session() != Some(member.slot)
        {
            return Err(Error::Permission);
        }
        let bind = |identifier, message, epoch_revision| OperationBinding {
            source: source.slot,
            member: Some(member.slot),
            message,
            epoch,
            identifier,
            epoch_revision,
        };
        let (binding, job, group, deadline) = match generation {
            KeyGeneration::Shared { identifier } => {
                let order = self
                    .known_identifier_order(source.room, &identifier)?
                    .unwrap_or(self.profile.endian);
                let (is_group, level) = crate::epoch::identifier_order(order, &identifier);
                let group_slot = if is_group && level != 0 {
                    let admitted = e.groups.iter().find_map(|(slot, group)| {
                        (group.identifier == identifier && group.proposal.is_some()).then_some(slot)
                    });
                    let Some(admitted) = admitted else {
                        let reason = if row.group_proposal_position(es, &identifier).is_ok() {
                            Fault::Timeout
                        } else {
                            Fault::NotReady
                        };
                        return Err(reason.into());
                    };
                    admitted
                } else {
                    self.ensure_group(source.room, es, identifier)?
                };
                let row = self.rooms.get(source.room)?;
                let e = row.epochs.get(es)?;
                if row.derivation.pending() {
                    return Err(Fault::WouldBlock.into());
                }
                let group = e.groups.get(group_slot)?;
                if !group.valid || group.key.is_some() || group.phase == KeyPhase::Generating {
                    return Err(Fault::Conflict.into());
                }
                let (is_group, level) =
                    crate::epoch::identifier_order(group.identifier_order, &identifier);
                let (message, deadline) = if is_group && level > 0 {
                    let proposal = group.proposal.ok_or(Fault::NotReady)?;
                    let node = row
                        .history
                        .get(row.find_node(&proposal).ok_or(Fault::NotReady)?)?;
                    if !node.local_sent
                        || node.auth.and_then(|a| a.owner).map(|o| o.contact) != Some(contact)
                    {
                        return Err(Error::Permission);
                    }
                    let deadline = deadline.min(self.group_proposal_deadline(
                        source.room,
                        es,
                        identifier,
                        proposal,
                    )?);
                    if now >= deadline {
                        return Err(Fault::Timeout.into());
                    }
                    (proposal, deadline)
                } else {
                    ([0; 64], deadline)
                };
                (
                    bind(identifier, message, e.revision),
                    Job::SharedKey,
                    Some(group_slot),
                    deadline,
                )
            }
            KeyGeneration::Ephemeral { valid_until } => {
                if valid_until <= now || valid_until == u64::MAX {
                    return Err(Fault::InvalidInput.into());
                }
                if e.ephemeral_at(now).is_some()
                    || row.operations.iter().any(|(_, o)| {
                        o.binding.epoch == epoch
                            && matches!(&o.job, Job::EphemeralKey { .. })
                            && !matches!(
                                o.phase,
                                OperationPhase::Complete
                                    | OperationPhase::Failed
                                    | OperationPhase::Cancelled
                            )
                    })
                {
                    return Err(Fault::Conflict.into());
                }
                (
                    bind([0; 32], [0; 64], e.revision),
                    Job::EphemeralKey { valid_until },
                    None,
                    deadline,
                )
            }
        };
        let operation = self
            .queue_provider_operation(source.room, OperationDraft::new(binding, job, deadline))?;
        if let Some(group) = group {
            self.rooms
                .get_mut(source.room)?
                .epochs
                .get_mut(es)?
                .groups
                .get_mut(group)?
                .phase = KeyPhase::Generating;
        }
        Ok(operation)
    }
    /// Prepare one original bounded shared-key-provider job for an authorized epoch.
    pub fn request_shared_key(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        epoch: Hash,
        id: ShortHash,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.key_operation(
            source,
            member,
            epoch,
            KeyGeneration::Shared { identifier: id },
            now,
            deadline,
        )
    }
    /// Prepare one actual ephemeral-key-provider job with its original expiry.
    pub fn request_ephemeral_key(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        epoch: Hash,
        valid_until: u64,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.key_operation(
            source,
            member,
            epoch,
            KeyGeneration::Ephemeral { valid_until },
            now,
            deadline,
        )
    }
    fn checked_key_job(&self, binding: Binding<'id>, now: u64) -> Result<Slot, Error> {
        let op = self.check_binding(binding)?;
        if op.phase != OperationPhase::Taken || op.deadline <= now {
            return Err(Fault::StaleGeneration.into());
        }
        let row = self.rooms.get(binding.source.room)?;
        let e = row
            .find_epoch(&binding.epoch)
            .ok_or(Fault::StaleGeneration)?;
        let epoch = row.epochs.get(e)?;
        let m = row
            .sessions
            .get(binding.member.ok_or(Fault::StaleGeneration)?.slot)?;
        if binding.message != [0; 64] {
            let node = row.history.get(
                row.find_node(&binding.message)
                    .ok_or(Fault::StaleGeneration)?,
            )?;
            if now
                >= self.group_proposal_deadline(
                    binding.source.room,
                    e,
                    binding.identifier,
                    binding.message,
                )?
                || matches!(node.phase, MessagePhase::Deleted | MessagePhase::Rejected)
                || !node.semantic_applied
                || !node.local_sent
                || node.epoch != binding.epoch
                || !node
                    .auth
                    .and_then(|a| a.owner)
                    .is_some_and(|o| crate::graph::owner(m).covers(o))
                || !matches!(node.body(&self.frames)?,Body::Group {identifier,..} if *identifier==binding.identifier)
            {
                return Err(Fault::StaleGeneration.into());
            }
        }

        if epoch.revision != binding.epoch_revision
            || !epoch.is_complete()
            || !row.epoch_has_member(epoch, m.contact)
            || m.phase != SessionPhase::Active
            || row.local_session() != Some(binding.member.ok_or(Fault::StaleGeneration)?.slot)
        {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(e)
    }
    /// Install only the actual key capability returned for this original admitted job.
    pub fn complete_shared_key(
        &mut self,
        binding: Binding<'id>,
        key: crypto::AeadKey,
        now: u64,
    ) -> Result<(), Error> {
        let e = self.checked_key_job(binding, now)?;
        if !matches!(&self.check_binding(binding)?.job, Job::SharedKey) {
            return Err(Fault::Conflict.into());
        }
        self.reserve_events(SHARED_KEY_COMPLETION_EVENTS)?;
        let (g, local_only) = self
            .rooms
            .get(binding.source.room)?
            .epochs
            .get(e)?
            .groups
            .iter()
            .find_map(|(s, g)| {
                (g.identifier == binding.identifier && g.phase == KeyPhase::Generating).then_some((
                    s,
                    g.confirmations.is_empty() && g.key_custody == GroupKeyCustody::Provisional,
                ))
            })
            .ok_or(Fault::StaleGeneration)?;
        self.install_group_key(binding.source.room, e, g, key)?;
        if binding.message != [0; 64] && local_only {
            let group = self
                .rooms
                .get_mut(binding.source.room)?
                .epochs
                .get_mut(e)?
                .groups
                .get_mut(g)?;
            group.key_custody = GroupKeyCustody::Provisional;
        }
        self.rooms
            .get_mut(binding.source.room)?
            .operations
            .get_mut(binding.operation.slot)?
            .phase = OperationPhase::Complete;
        self.event(Event::OperationChanged(
            binding.operation,
            OperationPhase::Complete,
        ))?;
        Ok(())
    }
    /// Install only the actual ephemeral capability returned for its original job.
    pub fn complete_ephemeral_key(
        &mut self,
        binding: Binding<'id>,
        key: crypto::EcdheSecret,
        now: u64,
    ) -> Result<(), Error> {
        let e = self.checked_key_job(binding, now)?;
        let Job::EphemeralKey { valid_until } = &self.check_binding(binding)?.job else {
            return Err(Fault::Conflict.into());
        };
        let until = *valid_until;
        if until <= now {
            return Err(Fault::Timeout.into());
        }
        self.reserve_events(1)?;
        let epoch = self.rooms.get_mut(binding.source.room)?.epochs.get_mut(e)?;
        epoch.ephemeral = Some(EphemeralRecipient {
            public: key.public_key(),
            secret: key,
            valid_until: until,
        });
        self.rooms
            .get_mut(binding.source.room)?
            .operations
            .get_mut(binding.operation.slot)?
            .phase = OperationPhase::Complete;
        self.event(Event::OperationChanged(
            binding.operation,
            OperationPhase::Complete,
        ))?;
        Ok(())
    }
    /// Seal an actual possessed epoch key into the official encrypted record.
    /// The returned ciphertext is not a NAMESTORE commit or zone-signature fact.
    pub fn seal_epoch_record(
        &mut self,
        room: Room<'id>,
        epoch: &Hash,
        id: &ShortHash,
        root: &crypto::records::RecordSecret,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<crypto::records::EpochRecord, Error> {
        let room = self.check_room(room)?;
        let row = self.rooms.get_mut(room)?;
        let e = row.find_epoch(epoch).ok_or(Fault::NotFound)?;
        let e = row.epochs.get_mut(e)?;
        if !e.is_complete() {
            return Err(Fault::NotReady.into());
        }
        let (_, g) = e
            .groups
            .iter_mut()
            .find(|(_, g)| {
                g.identifier == *id
                    && g.key.is_some()
                    && matches!(g.phase, KeyPhase::Present | KeyPhase::Revoked)
            })
            .ok_or(Fault::NotReady)?;
        let sealed = crypto::records::EpochRecord::seal(
            root,
            &row.key,
            epoch,
            id,
            u32::from(g.valid),
            g.key.as_ref().ok_or(Fault::NotReady)?,
            entropy,
        )?;
        // The returned ciphertext is independently usable by its caller.
        g.key_custody = GroupKeyCustody::Retained;
        Ok(sealed)
    }
    /// Complete only an original explicit record-provider job. Exact original
    /// source/member/zone-public/epoch/identifier/revision is checked before
    /// real record AEAD. A flags0 record restores only historical capability,
    /// directly Revoked; flags1 can never revive an already revoked identifier.
    /// No NAMESTORE zone signature, native retrieval or fsync is invented here.
    pub fn complete_epoch_record(
        &mut self,
        binding: Binding<'id>,
        root: &crypto::records::RecordSecret,
        record: wire::records::Record<'_>,
        now: u64,
    ) -> Result<(), Error> {
        let (e, identifier_order) = self.checked_record_job(binding, now)?;
        let wire::records::Record::EpochKey {
            room_key,
            epoch,
            identifier,
            flags,
            ..
        } = record
        else {
            return Err(Fault::InvalidInput.into());
        };
        if *room_key != self.rooms.get(binding.source.room)?.key
            || *epoch != binding.epoch
            || *identifier != binding.identifier
        {
            return Err(Error::AttributionConflict);
        }
        self.reserve_events(3)?;
        let key = crypto::records::open_epoch_record(root, record)?;
        if self
            .known_identifier_order(binding.source.room, identifier)?
            .is_some_and(|known| known != identifier_order)
        {
            return Err(Error::AttributionConflict);
        }
        let historical = flags & 1 == 0;
        let g = self.ensure_record_group(
            binding.source.room,
            e,
            *identifier,
            identifier_order,
            historical,
        )?;
        // Source cannot change while &mut self is owned. The original record
        // job remains Taken until the actual scoped capability is installed.
        if historical {
            self.install_historical_key(binding.source.room, e, g, key)?;
        } else {
            self.install_group_key(binding.source.room, e, g, key)?;
        }
        self.rooms
            .get_mut(binding.source.room)?
            .operations
            .get_mut(binding.operation.slot)?
            .phase = OperationPhase::Complete;
        self.event(Event::OperationChanged(
            binding.operation,
            OperationPhase::Complete,
        ))?;
        Ok(())
    }
    /// Prepare an actual local encrypted-record lookup without withdrawing or
    /// changing any present key. The original current local member/source and
    /// zone public snapshot remain bound; private record AEAD is the historical
    /// key recovery authority, not an invented old-epoch membership grant.
    pub fn request_epoch_record(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        epoch: Hash,
        id: ShortHash,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.request_epoch_record_profiled(
            source,
            member,
            EpochRecordTarget {
                epoch,
                identifier: id,
                identifier_order: Some(self.profile.endian),
            },
            now,
            deadline,
        )
    }
    /// Request the actual original record with explicit identifier creator
    /// provenance; a native record producer/receiver ABI does not imply it.
    pub fn request_epoch_record_profiled(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        target: EpochRecordTarget,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        let EpochRecordTarget {
            epoch,
            identifier: id,
            identifier_order,
        } = target;
        if self.mode != Mode::Client {
            return Err(Error::Permission);
        }
        let (public, _) = self.local_sender(source, member)?;
        if now >= deadline || deadline == u64::MAX {
            return Err(Fault::Timeout.into());
        }
        self.reserve_events(2)?;
        let row = self.rooms.get(source.room)?;
        let e = row.find_epoch(&epoch).ok_or(Fault::NotReady)?;
        if !row.epochs.get(e)?.is_complete() {
            return Err(Fault::NotReady.into());
        }
        if row.operations.iter().any(|(_, op)| {
            op.binding.epoch == epoch
                && op.binding.identifier == id
                && matches!(&op.job, Job::EpochRecord { .. })
                && !matches!(
                    op.phase,
                    OperationPhase::Complete | OperationPhase::Failed | OperationPhase::Cancelled
                )
        }) {
            return Err(Fault::WouldBlock.into());
        }
        let identifier_order = self
            .known_identifier_order(source.room, &id)?
            .or(identifier_order)
            .ok_or(Fault::NotReady)?;
        let group = row
            .epochs
            .get(e)?
            .groups
            .iter()
            .find_map(|(slot, group)| (group.identifier == id).then_some(slot));
        let binding = OperationBinding {
            source: source.slot,
            member: Some(member.slot),
            message: [0; 64],
            epoch,
            identifier: id,
            epoch_revision: self.rooms.get(source.room)?.epochs.get(e)?.revision,
        };
        let mut draft = OperationDraft::new(
            binding,
            Job::EpochRecord {
                public,
                identifier_order,
            },
            deadline,
        );
        draft.group_keys = [group, None];
        self.queue_provider_operation(source.room, draft)
    }
    fn checked_record_job(
        &self,
        binding: Binding<'id>,
        now: u64,
    ) -> Result<(Slot, wire::profile::Endian), Error> {
        if self.mode != Mode::Client {
            return Err(Error::Permission);
        }
        let op = self.check_binding(binding)?;
        if op.phase != OperationPhase::Taken || op.deadline <= now {
            return Err(Fault::StaleGeneration.into());
        }
        let Job::EpochRecord {
            public,
            identifier_order,
        } = &op.job
        else {
            return Err(Fault::Conflict.into());
        };
        let member = binding.member.ok_or(Fault::StaleGeneration)?;
        if self.local_sender(binding.source, member)?.0 != *public {
            return Err(Fault::StaleGeneration.into());
        }
        let row = self.rooms.get(binding.source.room)?;
        let e = row
            .find_epoch(&binding.epoch)
            .ok_or(Fault::StaleGeneration)?;
        let epoch = row.epochs.get(e)?;
        if !epoch.is_complete() || epoch.revision != binding.epoch_revision {
            return Err(Fault::StaleGeneration.into());
        }
        if let Some(group) = op.group_keys[0]
            && epoch.groups.get(group)?.identifier != binding.identifier
        {
            return Err(Fault::StaleGeneration.into());
        }
        Ok((e, *identifier_order))
    }
}
