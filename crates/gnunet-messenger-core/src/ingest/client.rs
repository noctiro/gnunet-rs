//! Borrowed admission of a signed SEND on its original application source.

use super::{
    CommittedRoomHistory, Core, Error, Fault, HashedMessage, MessageContent, OriginalFrame,
};
use crate::{
    BodyLayout, Hash, LocalSend, OriginalLayout, OriginalSigner, PublicKey, ReceiveMeta, ShortHash,
    Source,
    wire::{envelope::Kind, padding, profile::Profile},
};
use core::fmt;

/// A structurally valid local SEND tied to its exact source and history view.
/// Preparing it does not authenticate it or reserve storage.
pub struct ClientSend<'id, 'frame, 'history> {
    source: Source<'id>,
    principal: (PublicKey, ShortHash),
    original: OriginalFrame<'frame>,
    archive: Option<&'history CommittedRoomHistory<'history, 'history>>,
    archived: bool,
}

impl fmt::Debug for ClientSend<'_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSend")
            .field("kind", &self.kind())
            .field("archived", &self.archived)
            .finish_non_exhaustive()
    }
}

impl ClientSend<'_, '_, '_> {
    /// The signed original's canonical digest, before signature verification.
    #[must_use]
    pub fn hash(&self) -> &Hash {
        self.original.hash()
    }

    /// The decoded original kind, before signature verification.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.original.message.message().header().kind
    }

    /// Whether detached metadata supplied the original body layout.
    #[must_use]
    pub const fn is_archived(&self) -> bool {
        self.archived
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Prepare the unpadded original on its current local source. Use the
    /// detached layout when present; otherwise resolve the allowed live layout
    /// for the actual bound client key, original kind and canonical digest.
    ///
    /// # Errors
    /// Rejects a stale source, wrong room or history, conflicting archived
    /// signer or kind, or invalid wire shape or layout.
    pub fn prepare_client_send<'frame, 'history>(
        &self,
        source: Source<'id>,
        request: LocalSend<'frame>,
        profile: Profile,
        archive: Option<&'history CommittedRoomHistory<'history, 'history>>,
        select: impl FnOnce(&PublicKey, Kind, &Hash) -> Result<BodyLayout, Error>,
    ) -> Result<ClientSend<'id, 'frame, 'history>, Error> {
        let principal = self.service_client(source)?;
        let (public, member) = principal;
        let room = self.rooms.get(source.room)?;
        let pad = padding::Decode::Absent;
        if &room.key != request.key() || room.sources.get(source.slot)?.padding != pad {
            return Err(Error::Permission);
        }
        if let Some(archive) = archive {
            self.check_working_history(source.room, archive)?;
        }

        let content = MessageContent::decode(request.encoded().expose(), profile, pad)?;
        let header = content.header();
        if matches!(
            header.kind,
            Kind::INFO | Kind::PEER | Kind::MISS | Kind::MERGE | Kind::CONNECTION
        ) {
            return Err(Fault::PermissionDenied.into());
        }
        if header.sender_id != &member {
            return Err(Error::Permission);
        }
        let (message, (layout, archived)) =
            HashedMessage::decode_with::<_, Error>(content, |kind, hash| {
                let signer = OriginalSigner::Member(public);
                let recorded = archive
                    .map(|view| view.detached_layout(hash))
                    .transpose()?
                    .flatten();
                let body = match recorded {
                    Some((recorded_kind, recorded)) => {
                        if recorded_kind != kind || recorded.signer.is_some_and(|s| s != signer) {
                            return Err(Fault::Authentication.into());
                        }
                        recorded.body
                    }
                    None => select(&public, kind, hash)?,
                };
                let layout = OriginalLayout {
                    body,
                    padding: profile,
                    signer: Some(signer),
                };
                Ok((layout.body_profile(kind)?, (layout, recorded.is_some())))
            })?;
        Ok(ClientSend {
            source,
            principal,
            original: OriginalFrame {
                message,
                pad,
                layout,
            },
            archive,
            archived,
        })
    }

    /// Admit the exact prepared original using current room state. Detached
    /// replicas are checked again and cannot replace a retained original.
    ///
    /// # Errors
    /// Rejects stale sources or assignments, invalid attribution, and admission
    /// or storage failures. Preparation alone never grants membership.
    pub fn receive_client_send(&mut self, send: ClientSend<'id, '_, '_>) -> Result<(), Error> {
        let ClientSend {
            source,
            principal,
            original,
            archive,
            ..
        } = send;
        if self.service_client(source)? != principal {
            return Err(Fault::StaleGeneration.into());
        }
        self.check_receive_capacity(original.bytes().len())?;
        let meta = ReceiveMeta {
            epoch: self.rooms.get(source.room)?.current_epoch,
            flags: 0,
            requested: false,
            sender_hash: None,
            context: None,
        };
        self.receive_borrowed_decoded(source, meta, original, archive)
            .map(|_| ())
    }
}
