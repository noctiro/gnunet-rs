//! Borrowed CADET ingress tied to the actual service source and history view.

use super::{
    CommittedRoomHistory, Core, Error, Fault, HashedContent, MessageContent, OriginalFrame,
};
use crate::{
    BodyLayout, Hash, OriginalLayout, OriginalSigner, ReceiveMeta, Room, Source, SourceRole,
    carrier,
    wire::{body::Body, envelope::Kind, padding, profile::Profile, receive_flag},
};

/// A decoded peer original on an exact live source. Its sender and signature
/// remain unverified until admission.
pub struct PeerReceive<'id, 'frame, 'history> {
    source: Source<'id>,
    original: OriginalFrame<'frame>,
    archive: Option<&'history CommittedRoomHistory<'history, 'history>>,
    archived: bool,
}

impl core::fmt::Debug for PeerReceive<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerReceive")
            .field("kind", &self.kind())
            .field("archived", &self.archived)
            .finish_non_exhaustive()
    }
}

impl PeerReceive<'_, '_, '_> {
    /// Canonical digest of the original, before signature verification.
    #[must_use]
    pub fn hash(&self) -> &Hash {
        self.original.hash()
    }

    /// Decoded original kind, before signature verification.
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
    /// Prepare one original before consuming any receive or fanout credit.
    /// Interpret padding using the actual source and its transport profile.
    /// An exact detached record supplies the original body layout first;
    /// otherwise the host may select a layout using the exact borrowed content.
    ///
    /// # Errors
    /// Rejects a stale or non-peer source, wrong history, invalid frame or
    /// layout, or an unsupported INFO version.
    pub fn prepare_peer_receive<'frame, 'history>(
        &self,
        source: Source<'id>,
        input: &'frame [u8],
        transport: Profile,
        archive: Option<&'history CommittedRoomHistory<'history, 'history>>,
        select: impl FnOnce(
            Room<'id>,
            &HashedContent<'frame>,
        ) -> Result<(BodyLayout, Option<OriginalSigner>), Error>,
    ) -> Result<PeerReceive<'id, 'frame, 'history>, Error> {
        let pad = self.peer_ingress(source)?;
        if input.len() > self.limits.frame_bytes {
            return Err(Fault::TooLarge.into());
        }
        if let Some(archive) = archive {
            self.check_working_history(source.room, archive)?;
        }
        let content = HashedContent::new(MessageContent::decode(input, transport, pad)?);
        let kind = content.header().kind;
        let detached = archive
            .map(|view| view.detached_layout(content.digest()))
            .transpose()?
            .flatten();
        let (body, signer) = match detached {
            Some((recorded, layout)) => {
                if recorded != kind {
                    return Err(Fault::Authentication.into());
                }
                (layout.body, layout.signer)
            }
            None => select(self.instance.room_id(source.room), &content)?,
        };
        let layout = OriginalLayout {
            body,
            padding: transport,
            signer,
        };
        layout.validate()?;
        let message = content.decode_body(layout.body_profile(kind)?)?;
        if let Body::Info { version } = message.message().body()
            && version != carrier::VERSION
        {
            return Err(Fault::Unsupported.into());
        }
        Ok(PeerReceive {
            source,
            original: OriginalFrame {
                message,
                pad,
                layout,
            },
            archive,
            archived: detached.is_some(),
        })
    }

    /// Admit the same original using the current room state. The caller owns
    /// the enclosing CADET receive credit and knows if it requested this hash.
    ///
    /// # Errors
    /// Rejects stale sources, failed attribution, or admission and storage failures.
    pub fn receive_peer(
        &mut self,
        prepared: PeerReceive<'id, '_, '_>,
        requested: bool,
    ) -> Result<(), Error> {
        let PeerReceive {
            source,
            original,
            archive,
            ..
        } = prepared;
        self.peer_ingress(source)?;
        self.check_receive_capacity(original.bytes().len())?;
        let meta = ReceiveMeta {
            epoch: self.rooms.get(source.room)?.current_epoch,
            flags: receive_flag::PEER,
            requested,
            sender_hash: None,
            context: None,
        };
        self.receive_borrowed_decoded(source, meta, original, archive)
            .map(|_| ())
    }

    fn peer_ingress(&self, source: Source<'id>) -> Result<padding::Decode, Error> {
        self.check_source(source)?;
        let row = self.rooms.get(source.room)?.sources.get(source.slot)?;
        if self.mode != crate::Mode::Service || !matches!(row.role, SourceRole::Peer(_)) {
            return Err(Error::Permission);
        }
        Ok(row.padding)
    }
}
