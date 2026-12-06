//! Bounded signing drafts and verified signer results.
use crate::{
    engine::Core,
    graph::{epoch_kind, peer_kind},
    operation::{OperationDraft, OperationPublisher},
    state::*,
    *,
};
use gnunet_hash::hash512;
use gnunet_types::{AbsoluteTime, Error as Fault};
use wire::{
    body::Body,
    envelope::{self, Kind, Signature, UnsignedHeader},
    profile::Profile,
};

#[cfg(feature = "alloc")]
mod client;
#[cfg(feature = "alloc")]
pub(crate) use client::ClientAuthor;
#[cfg(feature = "alloc")]
pub use client::SendComposer;

#[cfg(feature = "alloc")]
pub(crate) struct SigningPosition {
    pub previous: Hash,
    pub epoch: Hash,
}

enum DraftAuthority {
    Peer,
    #[cfg(feature = "alloc")]
    Client {
        member: Option<Slot>,
        group_keys: [Option<Slot>; 2],
        recipient: Option<crate::recipient::MemberRecipient>,
    },
    #[cfg(feature = "alloc")]
    HistoryRequest {
        member: Slot,
    },
}

struct SigningDraft {
    authority: DraftAuthority,
    public: PublicKey,
    sender: ShortHash,
    previous: Hash,
    epoch: Hash,
    now: u64,
    deadline: u64,
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    fn check_signing_draft(
        &self,
        source: Source<'id>,
        public: &PublicKey,
        now: u64,
        deadline: u64,
    ) -> Result<(), Error> {
        self.check_source(source)?;
        self.reserve_events(1)?;
        if now >= deadline || deadline == u64::MAX {
            return Err(Fault::Timeout.into());
        }
        wire::PublicKey::new(public)?;
        Ok(())
    }

    fn publish_signing_draft(
        &mut self,
        source: Source<'id>,
        draft: SigningDraft,
        body: Body<'_>,
    ) -> Result<(Operation<'id>, Hash), Error> {
        let profile = self.profile;
        self.write_signing_draft(
            source,
            draft,
            body.kind(),
            body.encoded_len(profile)?,
            |output| {
                if body.encode(profile, output)? != output.len() {
                    return Err(Fault::InvalidInput.into());
                }
                Ok(())
            },
        )
    }

    fn write_signing_draft(
        &mut self,
        source: Source<'id>,
        draft: SigningDraft,
        kind: Kind,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(Operation<'id>, Hash), Error> {
        let profile = self.profile;
        let (publisher, _) = self.operation_room(source.room)?;
        draft.write(source.slot, publisher, kind, len, profile, write)
    }
}

impl SigningDraft {
    fn write<'id>(
        self,
        source: Slot,
        publisher: OperationPublisher<'_, 'id>,
        kind: Kind,
        len: usize,
        profile: Profile,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(Operation<'id>, Hash), Error> {
        let SigningDraft {
            authority,
            public,
            sender,
            previous,
            epoch,
            now,
            deadline,
        } = self;
        let (encoding, member, class) = match authority {
            DraftAuthority::Peer => (Encoding::PeerMessage, None, OperationClass::Ordinary),
            #[cfg(feature = "alloc")]
            DraftAuthority::Client { member, .. } => {
                (Encoding::Ipc, member, OperationClass::Ordinary)
            }
            #[cfg(feature = "alloc")]
            DraftAuthority::HistoryRequest { member } => {
                (Encoding::Ipc, Some(member), OperationClass::Dependency)
            }
        };
        #[cfg(feature = "alloc")]
        let (group_keys, recipient) = match authority {
            DraftAuthority::Peer => ([None; 2], None),
            DraftAuthority::Client {
                group_keys,
                recipient,
                ..
            } => (group_keys, recipient),
            DraftAuthority::HistoryRequest { .. } => ([None; 2], None),
        };
        let timestamp = if epoch_kind(kind) { 0 } else { now };
        let full = len
            .checked_add(wire::envelope::HEADER_LEN)
            .ok_or(Fault::Overflow)?;
        let offset = message_offset(encoding);
        let physical = full.checked_add(offset).ok_or(Fault::Overflow)?;
        let limits = publisher.limits();
        if physical > limits.frame_bytes {
            return Err(Fault::TooLarge.into());
        }
        let header = UnsignedHeader {
            timestamp: AbsoluteTime::from_micros(timestamp),
            sender_id: &sender,
            previous: &previous,
            kind,
        };
        let key = publisher.room_key;
        publisher.write(
            class,
            physical,
            |output| {
                let (prefix, frame) = output.split_at_mut(offset);
                if encoding == Encoding::Ipc {
                    wire::encode_send_prefix(key, full, prefix)?;
                }
                write(&mut frame[envelope::HEADER_LEN..])?;
                let covered = wire::message::prepare_signing(header, profile, frame)?;
                Ok(hash512(covered.expose()))
            },
            |draft, hash| {
                let operation = OperationDraft::new(
                    OperationBinding {
                        source,
                        member,
                        message: *hash,
                        epoch,
                        identifier: [0; 32],
                        epoch_revision: 0,
                    },
                    Job::Sign {
                        frame: Some(draft),
                        encoding,
                        kind,
                        public,
                        sender,
                        previous,
                    },
                    deadline,
                );
                #[cfg(feature = "alloc")]
                let operation = operation.with_signing(kind, group_keys, recipient);
                operation
            },
        )
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Prepare an official raw peer message for the original caller-owned peer
    /// port. It is never encoded as a private invented IPC request.
    pub fn prepare_peer(
        &mut self,
        source: Source<'id>,
        sender: ShortHash,
        body: Body<'_>,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        self.check_source(source)?;
        if self.mode != Mode::Service
            || !peer_kind(body.kind())
            || !matches!(
                self.rooms.get(source.room)?.sources.get(source.slot)?.role,
                SourceRole::Peer(_) | SourceRole::ServiceSigner(_)
            )
        {
            return Err(Error::Permission);
        }
        let peer = self.local_peer.ok_or(Fault::NotReady)?;
        let mut public = [0; 36];
        public[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
        public[4..].copy_from_slice(&peer);
        self.check_signing_draft(source, &public, now, deadline)?;
        let room = self.rooms.get(source.room)?;
        let draft = SigningDraft {
            authority: DraftAuthority::Peer,
            public,
            sender,
            previous: room.last_message,
            epoch: room.current_epoch,
            now,
            deadline,
        };
        self.publish_signing_draft(source, draft, body)
            .map(|(operation, _)| operation)
    }
    /// Verify a detached signature against this taken draft and prepare the
    /// original allocation for transport. No message bytes arrive from the
    /// signer, and the draft's storage charge remains unchanged.
    ///
    /// # Errors
    /// Refuses stale, expired or unauthorized drafts, invalid signatures, and
    /// a full event queue. A refusal leaves the original draft available.
    pub fn complete_signature(
        &mut self,
        binding: Binding<'id>,
        signature: Signature<'_>,
        now: u64,
    ) -> Result<(), Error> {
        let op = self.check_binding(binding)?;
        if op.phase != OperationPhase::Taken || op.deadline <= now {
            return Err(Fault::StaleGeneration.into());
        }
        let Job::Sign {
            encoding,
            public,
            kind,
            frame: Some(_),
            ..
        } = &op.job
        else {
            return Err(Fault::Conflict.into());
        };
        let encoding = *encoding;
        let room = self.rooms.get(binding.source.room)?;
        match (encoding, room.sources.get(binding.source.slot)?.role) {
            (Encoding::Ipc, SourceRole::Client) => {}
            (Encoding::PeerMessage, SourceRole::Peer(_) | SourceRole::ServiceSigner(_))
                if peer_kind(*kind) && self.local_peer.is_some_and(|peer| public[4..] == peer) => {}
            _ => return Err(Error::Permission),
        }
        let public = *public;
        let event = self.events.vacant()?;
        crypto::signature::verify_digest(
            signature,
            wire::PublicKey::new(&public)?,
            binding.message(),
        )?;
        let op = self
            .rooms
            .get_mut(binding.source.room)?
            .operations
            .get_mut(binding.operation.slot)?;
        let Job::Sign { frame, .. } = &mut op.job else {
            return Err(Fault::Conflict.into());
        };
        let bytes = self
            .work
            .expose_mut(frame.as_mut().ok_or(Fault::Conflict)?)?;
        let length = bytes.len();
        envelope::write_signature(signature, &mut bytes[message_offset(encoding)..])?;
        op.job = Job::Wire {
            purpose: NativePurpose::Send,
            encoding,
            frame: frame.take(),
            length,
        };
        op.phase = OperationPhase::Prepared;
        event.insert(QueuedEvent::OperationChanged {
            room: binding.source.room,
            operation: binding.operation.slot,
            phase: OperationPhase::Prepared,
        });
        Ok(())
    }

    #[cfg(all(test, feature = "alloc"))]
    pub(crate) fn signing_body(&self, binding: Binding<'id>) -> Result<&[u8], Error> {
        let Job::Sign {
            frame: Some(frame),
            encoding,
            ..
        } = &self.check_binding(binding)?.job
        else {
            return Err(Fault::Conflict.into());
        };
        let bytes = self.work.expose(frame)?;
        bytes
            .get(message_offset(*encoding) + envelope::HEADER_LEN..)
            .ok_or(Fault::Conflict.into())
    }

    /// Original pending missing set. No timer silently retries a non-idempotent
    /// operation or swaps a lost source for a new MQ generation.
    pub fn missing_messages(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = (Hash, Source<'id>, bool)> + '_, Error> {
        let r = self.check_room(room)?;
        Ok(self
            .rooms
            .get(r)?
            .missing
            .iter()
            .map(move |(_, m)| (m.hash, self.source_id(r, m.source), m.absent)))
    }
    /// Whether this exact live source/hash has a retained required protocol
    /// dependency. Absence and its first requested deadline do not change the
    /// classification; this grants no retrieval result or replacement source.
    pub fn is_required_dependency(&self, source: Source<'id>, hash: &Hash) -> Result<bool, Error> {
        self.check_source(source)?;
        Ok(self
            .rooms
            .get(source.room)?
            .missing
            .iter()
            .any(|(_, missing)| missing.source == source.slot && missing.hash == *hash))
    }
    /// Required original causal/control hashes whose first GET has not been
    /// admitted. A matching absence or retired first request never renews this
    /// requirement; a different source generation remains a different cause.
    pub fn pending_dependencies(
        &self,
        room: Room<'id>,
    ) -> Result<impl Iterator<Item = (Hash, Source<'id>)> + '_, Error> {
        let r = self.check_room(room)?;
        Ok(self
            .rooms
            .get(r)?
            .missing
            .iter()
            .filter(|(_, m)| !m.absent && m.retry_at == 0)
            .map(move |(_, m)| (m.hash, self.source_id(r, m.source))))
    }
    /// Suppress repeated service-side dispatch of this exact peer dependency
    /// after the owner has admitted its one bounded request. The retained
    /// graph still requires the original, and a new native peer generation
    /// cannot inherit this observation.
    pub fn service_note_peer_dependency_dispatched(
        &mut self,
        source: Source<'id>,
        hash: &Hash,
        deadline: u64,
    ) -> Result<(), Error> {
        self.check_source(source)?;
        if deadline == 0 || deadline == u64::MAX {
            return Err(Fault::InvalidInput.into());
        }
        let room = self.rooms.get_mut(source.room)?;
        if self.mode != Mode::Service
            || !matches!(room.sources.get(source.slot)?.role, SourceRole::Peer(_))
        {
            return Err(Error::Permission);
        }
        let (_, missing) = room
            .missing
            .iter_mut()
            .find(|(_, missing)| missing.source == source.slot && missing.hash == *hash)
            .ok_or(Fault::NotFound)?;
        if missing.retry_at != 0 {
            return Err(Fault::Replay.into());
        }
        missing.retry_at = deadline;
        Ok(())
    }
    /// A provider failure is an actual local fact. A failed shared-key job does
    /// not install a key, advance the epoch or report a transmitted revolution.
    pub fn provider_failed(&mut self, binding: Binding<'id>, error: Error) -> Result<(), Error> {
        if matches!(self.check_binding(binding)?.job, Job::Wire { .. }) {
            return Err(Fault::Conflict.into());
        }
        self.reserve_events(2)?;
        let op = self
            .rooms
            .get_mut(binding.source.room)?
            .operations
            .get_mut(binding.operation.slot)?;
        if op.phase != OperationPhase::Taken {
            return Err(Fault::Replay.into());
        }
        op.phase = OperationPhase::Failed;
        self.event(Event::OperationChanged(
            binding.operation,
            OperationPhase::Failed,
        ))?;
        self.reset_failed_key_job(binding.source.room, binding.operation.slot)?;
        self.event(Event::ProviderFailed(binding, error))?;
        Ok(())
    }
    /// Native expiry/cancellation requires physical source stop. The core never
    /// issues a nonexistent Messenger cancel command, claims zero exposure or
    /// starts a retry on another source. Owner then calls source_stopped().
    pub fn source_requiring_stop(
        &self,
        room: Room<'id>,
        now: u64,
    ) -> Result<Option<Source<'id>>, Error> {
        let r = self.check_room(room)?;
        Ok(self
            .rooms
            .get(r)?
            .operations
            .iter()
            .find_map(|(_, o)| {
                (!matches!(
                    o.phase,
                    OperationPhase::Complete | OperationPhase::Cancelled | OperationPhase::Failed
                ) && o.deadline <= now)
                    .then_some(o.binding.source)
            })
            .map(|source| self.source_id(r, source)))
    }
    /// Earliest actual local timer, suitable for one owner-driven alarm. Native
    /// hard deadlines still belong to the original native adapter independently.
    pub fn next_deadline(&self, room: Room<'id>) -> Result<Option<u64>, Error> {
        let r = self.rooms.get(self.check_room(room)?)?;
        let mut min = semantic_deadline(r);
        for (_, o) in r.operations.iter() {
            if !matches!(
                o.phase,
                OperationPhase::Complete | OperationPhase::Failed | OperationPhase::Cancelled
            ) {
                observe_deadline(&mut min, o.deadline);
            }
        }
        #[cfg(feature = "alloc")]
        for (_, s) in r.subscriptions.iter() {
            if s.keep_alive
                && s.renew_operation.is_none()
                && let Some(d) = s.renew_at
            {
                observe_deadline(&mut min, d);
            }
        }
        Ok(min)
    }

    /// Next working-state timer consumed by [`Self::advance`]. A native
    /// transport deadline or work that needs an I/O poll has its own wake port.
    ///
    /// # Errors
    /// Rejects a foreign or stale room.
    pub fn next_semantic_deadline(&self, room: Room<'id>) -> Result<Option<u64>, Error> {
        Ok(semantic_deadline(self.rooms.get(self.check_room(room)?)?))
    }
}

fn observe_deadline(min: &mut Option<u64>, time: u64) {
    if time != u64::MAX {
        *min = Some(min.map_or(time, |old| old.min(time)));
    }
}

fn semantic_deadline(room: &RoomRow<'_>) -> Option<u64> {
    let mut min = None;
    if let Some(deadline) = room.history.deletion_deadline() {
        observe_deadline(&mut min, deadline);
    }
    for (_, subscription) in room.subscriptions.iter() {
        if !subscription.keep_alive {
            observe_deadline(&mut min, subscription.end.saturating_add(1));
        }
    }
    #[cfg(feature = "alloc")]
    if let Some(automatic) = room.automatic_proposal {
        observe_deadline(&mut min, automatic.expires);
    }
    #[cfg(feature = "alloc")]
    for (_, epoch) in room.epochs.iter() {
        if let Some(recipient) = &epoch.ephemeral {
            observe_deadline(&mut min, recipient.valid_until);
        }
        for (_, group) in epoch.groups.iter() {
            if group.appeal.is_some() {
                observe_deadline(&mut min, group.appeal_until);
            }
            observe_deadline(&mut min, group.expires);
        }
    }
    min
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    pub(crate) fn reset_failed_key_job(
        &mut self,
        room: Slot,
        operation: Slot,
    ) -> Result<(), Error> {
        let row = self.rooms.get_mut(room)?;
        #[cfg(feature = "alloc")]
        {
            let original = row.operations.get(operation)?;
            let identifier = original.binding.identifier;
            if matches!(&original.job, Job::SharedKey)
                && let Some(e) = row.find_epoch(&original.binding.epoch)
            {
                let epoch = row.epochs.get_mut(e)?;
                if let Some((_, g)) = epoch.groups.iter_mut().find(|(_, g)| {
                    g.identifier == identifier && g.phase == KeyPhase::Generating && g.key.is_none()
                }) {
                    g.phase = KeyPhase::Missing;
                    row.derivation.arm();
                }
            }
        }
        for (_, s) in row.subscriptions.iter_mut() {
            if s.renew_operation == Some(operation) {
                s.renew_operation = None;
                s.keep_alive = false;
                s.renew_at = None;
            }
        }
        Ok(())
    }
}

const fn message_offset(encoding: Encoding) -> usize {
    match encoding {
        Encoding::Ipc => wire::SEND_PREFIX,
        Encoding::PeerMessage => 0,
    }
}
