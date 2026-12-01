use super::*;
fn spend(budget: &mut usize, bytes: usize) -> Result<(), Error> {
    *budget = budget.checked_sub(bytes).ok_or(Fault::Capacity)?;
    Ok(())
}

fn count(r: &mut InputDecoder<impl Input>, limit: usize) -> Result<usize, Error> {
    r.size(limit)
}
impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    fn read_contact_key(&self, r: &mut InputDecoder<impl Input>) -> Result<ContactKey, Error> {
        let key = r.contact()?;
        self.contacts.check_issued(key)?;
        Ok(key)
    }
    pub(super) fn read_archive(
        &mut self,
        r: &mut InputDecoder<impl Input>,
        generation: u64,
        paged_image: Option<&[u8]>,
    ) -> Result<(), Error> {
        let l = self.limits;
        self.contacts.restore_generation(r.u64()?);
        let contacts = count(r, l.contacts)?;
        for _ in 0..contacts {
            let ContactRecord {
                at: slot,
                key,
                name,
                anonymous_context,
                canonical,
            } = ContactRecord::read(r, l, self.remaining_bytes())?;
            let width = contacts.max(slot.index + 1);
            let allocated = name.as_ref().map_or(0, ArchiveBytes::allocated);
            let metadata = self.contacts.reserve_restore(
                width,
                self.remaining_bytes()
                    .checked_sub(allocated)
                    .ok_or(Fault::Capacity)?,
            )?;
            self.charge(metadata)?;
            let budget = self.remaining_bytes();
            let name = name
                .map(|name| {
                    self.names
                        .retain(name, None, budget)
                        .map_err(|(error, _)| error)
                })
                .transpose()?;
            self.charge(name.as_ref().map_or(0, RetainedFrame::capacity))?;
            self.contacts.restore_entry(
                slot,
                ContactRow {
                    key,
                    name,
                    anonymous_context,
                    #[cfg(feature = "alloc")]
                    local: false,
                    canonical,
                },
            )?;
        }
        self.contacts.finish_restore();
        for _ in 0..count(r, l.rooms)? {
            let record = RoomRecord::read(r, l)?;
            let slot = record.at;
            if self.rooms.iter().any(|(_, room)| room.key == record.key) {
                return Err(Fault::Conflict.into());
            }
            if self.rooms.slot_at(slot.index).is_some() {
                return Err(Fault::Malformed.into());
            }
            let mut room = self.build_room(slot.index, record.key, None, record.profile)?;
            let mut room_budget = self
                .remaining_bytes()
                .checked_sub(room.metadata_bytes()?)
                .ok_or(Fault::Capacity)?;
            room.current_epoch = record.current_epoch;
            room.last_message = record.last_message;
            room.sequence = record.sequence;
            room.lineage = record.lineage;
            let sessions = count(r, l.sessions_per_room)?;
            for _ in 0..sessions {
                let SessionRecord { at, row } = SessionRecord::read(r, l, &record)?;
                self.contacts.get(row.contact)?;
                if room.sessions.iter().any(|(_, other)| other.key == row.key) {
                    return Err(Fault::Conflict.into());
                }
                let width = sessions.max(at.index + 1);
                let metadata = room.sessions.reserve_restore(width, room_budget)?;
                spend(&mut room_budget, metadata)?;
                room.sessions.restore_entry(at.index, at.generation, row)?;
            }
            room.sessions.finish_restore();
            for index in 0..room.sessions.backed_slots() {
                if let Some(session) = room.sessions.slot_at(index) {
                    room.schedule_completion(session)?;
                }
            }
            let messages = count(r, l.messages_per_room)?;
            for _ in 0..messages {
                let (record, _) = MessageRow::decode(r, l, room.sequence, room_budget)?;
                let mut auth = record.auth();
                let MessageRow {
                    at,
                    hash,
                    provenance,
                    phase,
                    frame,
                    padding,
                    layout,
                    cipher_layout,
                    plain_layout,
                    transcript_layout,
                    identifier_order,
                    semantic_applied,
                    complete,
                    parents,
                    references,
                    frontier_applied,
                    epoch,
                    kind,
                    semantic_kind,
                    timestamp,
                    sequence,
                    requested,
                    delete_at,
                    deleted_by,
                    discourse,
                    local_sent,
                    transcript,
                    private_recipient,
                    meta,
                    ..
                } = record;
                // Preserve sparse slot coordinates but avoid provisioning
                // unused higher indices. Dense archives reserve once.
                let width = messages.max(at.index + 1);
                let allocated = frame.as_ref().map_or(0, |(_, bytes)| bytes.allocated());
                let metadata = room.history.reserve_restore(
                    width,
                    room_budget.checked_sub(allocated).ok_or(Fault::Capacity)?,
                )?;
                spend(&mut room_budget, metadata)?;
                if let Some(owner) = auth.owner {
                    self.contacts.check_issued(owner.contact)?;
                    auth.session = room.find_session(owner.session).map(|(at, _)| at);
                }
                let origin = NodeOrigin::archived(
                    ArchivedFact {
                        generation,
                        sequence,
                    },
                    provenance,
                );
                let mut node = Node {
                    hash,
                    origin,
                    resume_pending: false,
                    meta,
                    phase,
                    frame: None,
                    #[cfg(feature = "alloc")]
                    plaintext: None,
                    auth: Some(auth),
                    padding,
                    layout,
                    cipher_layout,
                    plain_layout,
                    transcript_layout,
                    identifier_order,
                    semantic_applied,
                    complete,
                    parents,
                    references,
                    frontier_applied,
                    frontier_recent: false,
                    epoch,
                    epoch_indexed: true,
                    kind,
                    semantic_kind,
                    timestamp,
                    sequence,
                    work: Default::default(),
                    requested,
                    delete_at,
                    deleted_by,
                    discourse,
                    local_sent,
                    transcript,
                    private_recipient,
                    #[cfg(feature = "alloc")]
                    recipient: None,
                };
                if let Some((offset, bytes)) = frame {
                    node.frame = Some(if paged_image.is_some() && node.can_archive_original() {
                        // Keep only a locator. Global graph, body and signature
                        // validation still run against this guarded image.
                        RetainedFrame::Archived(ArchiveOriginalRange::at(offset, bytes.bytes()))
                    } else {
                        let frame = self
                            .frames
                            .retain(bytes, None, room_budget)
                            .map_err(|(error, _)| error)?;
                        spend(&mut room_budget, frame.capacity())?;
                        frame
                    });
                }
                room.history.restore_node(at, node)?;
            }
            room.history.finish_restore();
            let tips = count(r, l.messages_per_room)?;
            if tips > room.history.len() {
                return Err(Fault::Malformed.into());
            }
            for _ in 0..tips {
                let hash = r.array()?;
                let at = room.find_node(&hash).ok_or(Fault::Malformed)?;
                if !room.history.insert_tip(at)? {
                    return Err(Fault::Malformed.into());
                }
            }
            let aliases = alias_count(r, l)?;
            let bytes = room.epoch_aliases.reserve(aliases, room_budget)?;
            spend(&mut room_budget, bytes)?;
            for _ in 0..aliases {
                let key = r.array()?;
                let epoch = r.array()?;
                if key == [0; 64]
                    || room.alias(&key).is_some()
                    || room
                        .find_node(&key)
                        .and_then(|s| room.history.get(s).ok())
                        .is_some_and(|n| crate::graph::discourse_kind(n.kind))
                {
                    return Err(Fault::Malformed.into());
                }
                room.put_alias(key, epoch)?;
            }
            let epochs = count(r, l.epochs_per_room)?;
            for _ in 0..epochs {
                use crate::epoch::EpochMutation;
                let record = EpochRecord::read(r, l)?;
                let width = epochs.max(record.at.index + 1);
                let metadata = room.epochs.reserve_restore(width, room_budget)?;
                spend(&mut room_budget, metadata)?;
                if let EpochMutation::Join(contact) | EpochMutation::Leave(contact) =
                    record.mutation
                {
                    self.contacts.check_issued(contact)?;
                }
                let members = room.member_arena.restore(
                    record.members,
                    l.sessions_per_room,
                    room_budget,
                    || self.read_contact_key(r),
                )?;
                spend(&mut room_budget, members.owned_bytes()?)?;
                let (complete, revision) = record.finish(r)?;
                if room.find_epoch(&record.hash).is_some() {
                    return Err(Fault::Malformed.into());
                }
                room.epochs.restore_entry(
                    record.at.index,
                    record.at.generation,
                    EpochRow::hosted(
                        record.hash,
                        record.parents,
                        record.mutation,
                        complete.then_some(members),
                        revision,
                    ),
                )?;
            }
            room.epochs.finish_restore();
            no_subscriptions(r, l)?;
            for _ in 0..count(r, l.sources_per_room)? {
                let Some(peer) = read_peer(r)? else {
                    continue;
                };
                if room.queues.peers.iter().any(|p| p.peer == peer.peer) {
                    return Err(Fault::Malformed.into());
                }
                room.queues.peers.push(peer)?;
            }
            let bytes = room.retained_bytes()?;
            self.charge(bytes)?;
            self.rooms
                .restore_entry(slot.index, slot.generation, room)?;
        }
        self.rooms.finish_restore();
        Ok(())
    }
}
