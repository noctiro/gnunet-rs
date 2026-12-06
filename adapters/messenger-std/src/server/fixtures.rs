use super::Server;
use crate::core::{
    self, Core, Hash, OriginalLayout, PublicKey, ReceiveMeta, Room, ShortHash, Source, SourceRole,
    wire::{self, body::Body, padding},
};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_types::{Entropy, Error as Fault};
use gnunet_wire::official::AbsoluteTime;

pub(super) type Failure = Box<dyn std::error::Error>;

pub(super) struct Member<'c> {
    key: EddsaPrivateKey,
    pub public: PublicKey,
    id: ShortHash,
    pub source: Source<'c>,
}

impl<'c> Member<'c> {
    pub(super) fn attach(core: &mut Core<'c>, room: Room<'c>, seed: u8) -> Result<Self, Failure> {
        let key = EddsaPrivateKey::from_seed([seed; 32]);
        let mut public = [0; 36];
        public[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
        public[4..].copy_from_slice(key.public_key().as_bytes());
        let id = [seed; 32];
        let source = core.attach_source(room, SourceRole::Client, padding::Decode::Absent, None)?;
        core.bind_service_client(source, public, id)?;
        Ok(Self {
            key,
            public,
            id,
            source,
        })
    }

    pub(super) fn submit<E: Entropy, const O: usize>(
        &self,
        server: &mut Server<'c, '_, '_, E, O>,
        room: Room<'c>,
        previous: &Hash,
        body: Body<'_>,
        now: AbsoluteTime,
    ) -> Result<Hash, Failure> {
        let profile = server.limits.profile;
        let mut frame = [0; 512];
        let len = self.encode(previous, body, now, profile, &mut frame)?;
        let hash = server.core.receive_borrowed(
            self.source,
            ReceiveMeta {
                epoch: server.core.service_state(room)?.epoch,
                flags: 0,
                requested: false,
                sender_hash: None,
                context: None,
            },
            OriginalLayout::same(profile),
            &frame[..len],
        )?;
        server.core.advance(room, now.as_micros())?;
        server
            .core
            .service_attribution(room, &hash, server.room_history(room)?)?;
        server.drain_events();
        Ok(hash)
    }

    pub(in crate::server) fn encode(
        &self,
        previous: &Hash,
        body: Body<'_>,
        at: AbsoluteTime,
        profile: wire::profile::Profile,
        frame: &mut [u8],
    ) -> Result<usize, Failure> {
        let mut bytes = vec![0; body.encoded_len(profile)?];
        let len = body.encode(profile, &mut bytes)?;
        Ok(core::crypto::signature::encode_signed_peer(
            &self.key,
            core::crypto::signature::SigningHeader {
                timestamp: at,
                sender_id: &self.id,
                previous,
            },
            body.kind(),
            wire::SensitiveBytes::new(&bytes[..len]),
            profile,
            padding::Encode::Absent,
            frame,
        )?)
    }
}

pub(super) struct NoEntropy;

impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Fault> {
        Err(Fault::Entropy)
    }
}
