//! Explicit bounded producer policy. Packed padding belongs to its immediate
//! encoder; signed body/profile attribution belongs to its original signer/hash.
//! This module never falls back by trying host byte orders or modifies signatures.
use crate::core::{
    self, BodyLayout, OriginalSigner,
    archive::CommittedRoomHistory,
    crypto::signature::HashedContent,
    wire::{self, profile::Profile},
};
use gnunet_types::Error as Fault;
use wire::{body::Body, envelope::Kind};
/// One immutable explicitly configured original-message override.
#[derive(Clone, Copy)]
pub enum Selector {
    /// Exact original room/message and original signing principal.
    Message {
        /// Actual room capability key.
        room: [u8; 64],
        /// Exact canonical signed-message hash, excluding outer padding.
        hash: [u8; 64],
        /// Expected original cryptographic principal.
        signer: OriginalSigner,
    },
    /// Original member signing key; independent from a forwarding connection.
    Member([u8; 36]),
    /// Original peer-control signing key; independent from a forwarding connection.
    Peer([u8; 32]),
}
impl std::fmt::Debug for Selector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProducerSelector([REDACTED])")
    }
}
struct Rule {
    selector: Selector,
    body: BodyLayout,
}
/// Explicit per-peer transport contract. The pinned C endpoints encode AND
/// decode padding in their own host order, so cross-layout Rust adaptation may
/// need independent incoming/outgoing declarations; there is no wire negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transport {
    /// Remote daemon's native word layout for room port hashing.
    pub port: Profile,
    /// Encoder layout of actual incoming outer padding.
    pub incoming_padding: Profile,
    /// Layout required by that actual remote decoder for outgoing outer padding.
    pub outgoing_padding: Profile,
}
impl Transport {
    /// One explicitly declared unchanged C daemon ABI.
    pub const fn c_abi(profile: Profile) -> Self {
        Self {
            port: profile,
            incoming_padding: profile,
            outgoing_padding: profile,
        }
    }
    fn validate(self) -> Result<(), core::Error> {
        self.port.validate()?;
        self.incoming_padding.validate()?;
        self.outgoing_padding.validate()?;
        Ok(())
    }
}
/// Bounded explicit peer encoding/room encoding/original signer/message policy.
/// Portable denotes the mathematically profile-independent non-FILE SERVICE
/// grammar, not a claim that the original producer shared the local machine.
pub struct Policy {
    maximum: usize,
    rules: Vec<Rule>,
    relays: Vec<([u8; 32], Transport)>,
    rooms: Vec<([u8; 64], Profile)>,
    default_relay: Transport,
    default_room: Profile,
    common_file: Option<Profile>,
}
impl Policy {
    /// Configure source defaults explicitly. common_file declares the allowed
    /// FILE NAME_MAX for otherwise unspecified producers; None rejects unknown FILE
    /// layouts. No wire bytes or connection are used to guess this constraint.
    pub fn new(
        maximum: usize,
        default_relay: Profile,
        default_room: Profile,
        common_file: Option<Profile>,
    ) -> Result<Self, core::Error> {
        if maximum == 0 {
            return Err(Fault::Capacity.into());
        }
        default_relay.validate()?;
        default_room.validate()?;
        if let Some(p) = common_file {
            p.validate()?
        }
        let mut rules = Vec::new();
        let mut relays = Vec::new();
        let mut rooms = Vec::new();
        rules
            .try_reserve_exact(maximum)
            .map_err(|_| Fault::Capacity)?;
        relays
            .try_reserve_exact(maximum)
            .map_err(|_| Fault::Capacity)?;
        rooms
            .try_reserve_exact(maximum)
            .map_err(|_| Fault::Capacity)?;
        Ok(Self {
            maximum,
            rules,
            relays,
            rooms,
            default_relay: Transport::c_abi(default_relay),
            default_room,
            common_file,
        })
    }
    /// Bind an exact original producer policy; duplicate selectors are refused.
    pub fn insert(&mut self, selector: Selector, body: BodyLayout) -> Result<(), core::Error> {
        if let BodyLayout::Explicit(p) = body {
            p.validate()?
        }
        if self.rules.len() == self.maximum {
            return Err(Fault::Capacity.into());
        }
        let same = |a: Selector, b: Selector| match (a, b) {
            (
                Selector::Message {
                    room: a, hash: x, ..
                },
                Selector::Message {
                    room: b, hash: y, ..
                },
            ) => a == b && x == y,
            (Selector::Member(a), Selector::Member(b)) => a == b,
            (Selector::Peer(a), Selector::Peer(b)) => a == b,
            _ => false,
        };
        if self.rules.iter().any(|r| same(r.selector, selector)) {
            return Err(Fault::Conflict.into());
        }
        if let Selector::Member(public) = selector {
            wire::PublicKey::new(&public)?;
        }
        self.rules.push(Rule { selector, body });
        Ok(())
    }
    /// Explicit current relay daemon profile, used only for its port/padding.
    pub fn insert_relay(&mut self, peer: [u8; 32], profile: Profile) -> Result<(), core::Error> {
        self.insert_transport(peer, Transport::c_abi(profile))
    }
    /// Explicit independent transport profiles, for Rust/Rust or adapted endpoints.
    pub fn insert_transport(
        &mut self,
        peer: [u8; 32],
        transport: Transport,
    ) -> Result<(), core::Error> {
        transport.validate()?;
        if self.relays.len() == self.maximum {
            return Err(Fault::Capacity.into());
        }
        if self.relays.iter().any(|(p, _)| *p == peer) {
            return Err(Fault::Conflict.into());
        }
        self.relays.push((peer, transport));
        Ok(())
    }
    /// Explicit capability creator profile, used only for room flag interpretation.
    pub fn insert_room(&mut self, key: [u8; 64], profile: Profile) -> Result<(), core::Error> {
        profile.validate()?;
        if self.rooms.len() == self.maximum {
            return Err(Fault::Capacity.into());
        }
        if self.rooms.iter().any(|(k, _)| *k == key) {
            return Err(Fault::Conflict.into());
        }
        self.rooms.push((key, profile));
        Ok(())
    }
    /// Exact configured current relay profile; not an original signer assertion.
    pub fn relay(&self, peer: &[u8; 32]) -> Profile {
        self.transport(peer).port
    }
    /// Exact configured actual padding encoder/decoder profiles.
    pub fn transport(&self, peer: &[u8; 32]) -> Transport {
        self.relays
            .iter()
            .find(|(p, _)| p == peer)
            .map_or(self.default_relay, |(_, p)| *p)
    }
    /// Exact configured capability-creator profile, independent from a relay.
    pub fn room(&self, key: &[u8; 64]) -> Profile {
        self.rooms
            .iter()
            .find(|(k, _)| k == key)
            .map_or(self.default_room, |(_, p)| *p)
    }
    fn default_body(&self, kind: Kind) -> Result<BodyLayout, core::Error> {
        if !kind.is_known() {
            return Err(Fault::Unsupported.into());
        }
        if kind == Kind::FILE {
            self.common_file
                .map(BodyLayout::Explicit)
                .ok_or_else(|| Fault::Unavailable.into())
        } else {
            Ok(BodyLayout::Portable)
        }
    }
    fn subject(&self, signer: OriginalSigner, kind: Kind) -> Result<BodyLayout, core::Error> {
        self.rules
            .iter()
            .find_map(|r| match (r.selector, signer) {
                (Selector::Member(a), OriginalSigner::Member(b)) if a == b => Some(r.body),
                (Selector::Peer(a), OriginalSigner::Peer(b)) if a == b => Some(r.body),
                _ => None,
            })
            .map_or_else(|| self.default_body(kind), Ok)
    }

    fn exact(&self, key: &core::Hash, digest: &core::Hash) -> Option<(BodyLayout, OriginalSigner)> {
        self.rules.iter().find_map(|rule| match rule.selector {
            Selector::Message { room, hash, signer } if &room == key && &hash == digest => {
                Some((rule.body, signer))
            }
            _ => None,
        })
    }

    /// Resolve live layout rules for an unpadded SEND. Core binds the source
    /// and selects detached history before consulting these rules.
    pub(crate) fn application<'id, 'frame, 'history>(
        &self,
        core: &core::Core<'id>,
        source: core::Source<'id>,
        request: core::LocalSend<'frame>,
        archive: Option<&'history CommittedRoomHistory<'history, 'history>>,
    ) -> Result<core::ClientSend<'id, 'frame, 'history>, core::Error> {
        core.prepare_client_send(
            source,
            request,
            self.default_room,
            archive,
            |public, kind, digest| {
                let signer = OriginalSigner::Member(*public);
                if let Some((body, expected)) = self.exact(request.key(), digest) {
                    if expected != signer {
                        return Err(Fault::Authentication.into());
                    }
                    Ok(body)
                } else {
                    self.subject(signer, kind)
                }
            },
        )
    }
    /// Resolve the signed body's live producer rules. The enclosing transport
    /// and any detached original have already been handled by Core.
    pub(crate) fn incoming_body(
        &self,
        core: &core::Core<'_>,
        room: core::Room<'_>,
        content: &HashedContent<'_>,
    ) -> Result<(BodyLayout, Option<OriginalSigner>), core::Error> {
        let header = content.header();
        let digest = content.digest();
        if let Some((body, signer)) = self.exact(core.room_key(room)?, digest) {
            return Ok((body, Some(signer)));
        }
        if let Ok(message) = core.message(room, digest)
            && let Some(signer) = message.original_signer()
        {
            return Ok((message.layout().body, Some(signer)));
        }
        if matches!(
            header.kind,
            Kind::INFO | Kind::PEER | Kind::MISS | Kind::MERGE | Kind::CONNECTION
        ) {
            let signer = OriginalSigner::Peer(*header.sender_id);
            return Ok((self.subject(signer, header.kind)?, Some(signer)));
        }
        if header.kind == Kind::JOIN {
            let message = content.decode_body(Profile::LITTLE_255)?;
            let Body::Join { public_key, .. } = message.message().body() else {
                return Err(Fault::Malformed.into());
            };
            let signer = OriginalSigner::Member(*public_key.as_bytes());
            return Ok((self.subject(signer, header.kind)?, Some(signer)));
        }
        self.member_body(core, room, content)
    }

    fn member_body(
        &self,
        core: &core::Core<'_>,
        room: core::Room<'_>,
        content: &HashedContent<'_>,
    ) -> Result<(BodyLayout, Option<OriginalSigner>), core::Error> {
        let header = content.header();
        let candidates = || {
            Ok::<_, core::Error>(
                core.members(room)?
                    .filter(|(_, _, id, _)| id == header.sender_id)
                    .map(|(member, _, _, _)| core.member_public(member).copied()),
            )
        };
        let mut matching = candidates()?;
        let Some(first) = matching.next().transpose()? else {
            return Ok((self.default_body(header.kind)?, None));
        };
        let first = OriginalSigner::Member(first);
        let layout = self.subject(first, header.kind)?;
        let mut shared_signer = Some(first);
        for public in matching {
            let signer = OriginalSigner::Member(public?);
            if signer == first {
                continue;
            }
            if self.subject(signer, header.kind)? != layout {
                return self.match_member_layout(candidates()?, content);
            }
            shared_signer = None;
        }
        Ok((layout, shared_signer))
    }

    fn match_member_layout(
        &self,
        candidates: impl Iterator<Item = Result<core::PublicKey, core::Error>>,
        content: &HashedContent<'_>,
    ) -> Result<(BodyLayout, Option<OriginalSigner>), core::Error> {
        let kind = content.header().kind;
        let mut tried = Vec::new();
        let mut selected = None;
        for public in candidates {
            let public = public?;
            if tried.contains(&public) {
                continue;
            }
            tried.try_reserve(1).map_err(|_| Fault::Capacity)?;
            tried.push(public);
            let signer = OriginalSigner::Member(public);
            let body = self.subject(signer, kind)?;
            if let Ok(message) = content.decode_body(body.profile(kind)?)
                && message
                    .verify_member(wire::PublicKey::new(&public)?)
                    .is_ok()
            {
                if selected.is_some() {
                    return Err(Fault::Conflict.into());
                }
                selected = Some((body, Some(signer)));
            }
        }
        selected.ok_or_else(|| Fault::Authentication.into())
    }
}
