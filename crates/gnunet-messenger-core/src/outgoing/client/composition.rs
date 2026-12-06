//! Current member sends, including PRIVATE and SECRET composition.

use super::{AuthorStage, ClientAuthor, DraftAuthority, SigningDraft, SigningPosition};
use crate::{
    engine::Core,
    graph::{epoch_kind, owner, owns, peer_kind},
    recipient::MemberRecipient,
    *,
};
use gnunet_types::Error as Fault;
use wire::{body::Body, envelope::Kind};

/// A single send bound to a joined member, the current room frontier and a
/// finite signing deadline. The exclusive core borrow keeps these facts live
/// until the send is queued or the composer is dropped.
pub struct SendComposer<'core, 'id, const ROOMS: usize> {
    core: &'core mut Core<'id, ROOMS>,
    source: Source<'id>,
    member: Slot,
    public: PublicKey,
    sender: ShortHash,
    position: SigningPosition,
    now: u64,
    deadline: u64,
}

impl<'id, const ROOMS: usize> SendComposer<'_, 'id, ROOMS> {
    /// Seal a PRIVATE body for an active member of this room and queue it for
    /// signing. The short layout governs only the encrypted inner message.
    pub fn private(
        self,
        recipient: MemberSession<'id>,
        body: Body<'_>,
        payload: ShortLayout,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<Operation<'id>, Error> {
        self.core.check_member(recipient)?;
        if recipient.room != self.source.room {
            return Err(Error::Permission);
        }
        let recipient = self
            .core
            .rooms
            .get(recipient.room)?
            .sessions
            .get(recipient.slot)?;
        if recipient.phase != SessionPhase::Active {
            return Err(Fault::NotReady.into());
        }
        let attribution = MemberRecipient::new(owner(recipient), recipient.public);
        let (key, _) = crypto::EcdhePublic::decode_hpke(&recipient.hpke)?;
        let seal = crypto::message::PrivateSeal::new(key, body, payload)?;
        let draft = self.draft([None; 2], Some(attribution));
        self.core
            .write_signing_draft(
                self.source,
                draft,
                Kind::PRIVATE,
                seal.encoded_len(),
                |output| seal.seal_into(output, entropy).map_err(Error::from),
            )
            .map(|(operation, _)| operation)
    }

    /// Seal a SECRET body with the complete current epoch's whole-room
    /// announcement key and write it into the admitted signing payload.
    pub fn secret(
        self,
        body: Body<'_>,
        payload: ShortLayout,
        entropy: &mut impl crypto::Entropy,
    ) -> Result<Operation<'id>, Error> {
        if !crypto::message::permits_private(body.kind()) {
            return Err(Fault::InvalidInput.into());
        }
        let draft = self.draft([None; 2], None);
        let row = self.core.rooms.get(self.source.room)?;
        let epoch_slot = row
            .find_epoch(&self.position.epoch)
            .ok_or(Fault::NotReady)?;
        let epoch = row.epochs.get(epoch_slot)?;
        let contact = row.sessions.get(self.member)?.contact;
        if !epoch.is_complete() || !row.epoch_has_member(epoch, contact) {
            return Err(Error::Permission);
        }
        let announcement = epoch.best_announcement.ok_or(Fault::NotReady)?;
        let profile = self.core.profile;
        let (publisher, epochs) = self.core.operation_room(self.source.room)?;
        let group = epochs.get(epoch_slot)?.groups.get(announcement)?;
        if !group.valid
            || crate::epoch::identifier_order(group.identifier_order, &group.identifier).0
        {
            return Err(Error::Permission);
        }
        let key = group.key.as_ref().ok_or(Fault::NotReady)?;
        let seal = crypto::message::SecretSeal::new(&group.identifier, key, body, payload)?;
        draft
            .write(
                self.source.slot,
                publisher,
                Kind::SECRET,
                seal.encoded_len(),
                profile,
                |output| Ok(seal.seal_into(output, entropy)?),
            )
            .map(|(operation, _)| operation)
    }

    fn queue(self, body: Body<'_>) -> Result<Operation<'id>, Error> {
        let room = self.core.rooms.get(self.source.room)?;
        let group_keys = self
            .core
            .group_keys_for_message(room, &self.position.epoch, body)?;
        let draft = self.draft(group_keys, None);
        self.core
            .publish_signing_draft(self.source, draft, body)
            .map(|(operation, _)| operation)
    }

    fn draft(
        &self,
        group_keys: [Option<Slot>; 2],
        recipient: Option<MemberRecipient>,
    ) -> SigningDraft {
        SigningDraft {
            authority: DraftAuthority::Client {
                member: Some(self.member),
                group_keys,
                recipient,
            },
            public: self.public,
            sender: self.sender,
            previous: self.position.previous,
            epoch: self.position.epoch,
            now: self.now,
            deadline: self.deadline,
        }
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Bind one encrypted send to a live local author before using entropy.
    /// The composer borrows this core until it queues a message or is dropped.
    pub fn compose_send(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        now: u64,
        deadline: u64,
    ) -> Result<SendComposer<'_, 'id, ROOMS>, Error> {
        let author = self.local_author(source, member)?;
        self.admit_current_send(author, now, deadline)
    }

    fn admit_current_send(
        &mut self,
        author: ClientAuthor<'id>,
        now: u64,
        deadline: u64,
    ) -> Result<SendComposer<'_, 'id, ROOMS>, Error> {
        let AuthorStage::Joined(member) = author.stage else {
            return Err(Error::Permission);
        };
        let source = author.source;
        if self.frontier_sync_required(self.event_room(source.room))? {
            return Err(Fault::NotReady.into());
        }
        self.check_signing_draft(source, &author.public, now, deadline)?;
        let room = self.rooms.get(source.room)?;
        let position = SigningPosition {
            previous: room.last_message,
            epoch: room.current_epoch,
        };
        Ok(SendComposer {
            core: self,
            source,
            member: member.slot,
            public: author.public,
            sender: author.sender,
            position,
            now,
            deadline,
        })
    }

    /// Prepare an actual member-owned message. Service/peer-generated kinds
    /// require their separate actual signer port. Key-transfer producers should
    /// use the dedicated preparation methods to bind actual possessed keys.
    /// Key controls require their original epoch, groups and event references.
    pub fn prepare_send(
        &mut self,
        source: Source<'id>,
        member: MemberSession<'id>,
        body: Body<'_>,
        now: u64,
        deadline: u64,
    ) -> Result<Operation<'id>, Error> {
        let author = self.local_author(source, member)?;
        let row = self.rooms.get(source.room)?;
        let session = row.sessions.get(member.slot)?;
        if peer_kind(body.kind())
            || matches!(
                body,
                Body::Join { .. } | Body::Private { .. } | Body::Secret { .. }
            )
        {
            return Err(Error::Permission);
        }
        if let Body::Deletion { hash, .. } = body {
            let target = row
                .history
                .get(row.find_node(hash).ok_or(Fault::NotFound)?)?;
            if epoch_kind(target.kind) || !owns(session, target) {
                return Err(Error::Permission);
            }
        }
        if let Body::Group {
            identifier,
            initiator,
            partner,
            ..
        } = body
        {
            let (group, level) = crate::epoch::identifier_order(self.profile.endian, identifier);
            if !group {
                return Err(Fault::InvalidInput.into());
            }
            let epoch = row.find_epoch(&row.current_epoch).ok_or(Fault::NotReady)?;
            if row.group_proposal_position(epoch, identifier).is_ok() {
                return Err(Fault::Conflict.into());
            }
            let parents = [
                row.find_node(initiator).ok_or(Fault::NotReady)?,
                row.find_node(partner).ok_or(Fault::NotReady)?,
            ];
            self.check_group_parents(source.room, epoch, level, parents, session.contact)?;
        }
        self.admit_current_send(author, now, deadline)?.queue(body)
    }
}
