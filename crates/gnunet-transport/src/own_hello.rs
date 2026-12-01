//! Immutable aggregate purpose7 candidate and ordinary binary HELLO projection.
//! Reuses the HELLO codec and explicit Reference029 metadata-only profile.
use crate::{
    addresses::{Publication, PublicationId},
    own::{Authority, CommitOutcome, HELLO_TTL, PublicationBounds, REFRESH_CAP},
};
use alloc::{sync::Arc, vec::Vec};
use gnunet_crypto::{EddsaPublicKey, EddsaSignature};
use gnunet_hello::{
    AbsoluteTime, BlockHeader, Limits, MESSAGE_FIXED_LEN, SIGNATURE_PURPOSE, SIGNED_PAYLOAD_LEN,
    SignatureProfile, replace_message_signature,
};
use gnunet_types::Error;

/// An original aggregate generation, distinct from another refresh of the same
/// URI set. It is not a wire id and cannot be reconstructed from a disk cache.
#[derive(Clone, Debug)]
pub struct HelloOfferId {
    scope: Arc<()>,
    set: PublicationId,
    authority: Authority,
}
impl PartialEq for HelloOfferId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope)
    }
}
impl Eq for HelloOfferId {}
impl HelloOfferId {
    /// Original physical authority retained by this exact aggregate offer.
    pub fn authority(&self) -> &Authority {
        &self.authority
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Offered,
    Issued,
    Verified,
    Writing,
    Unknown,
    Committed,
    Refused,
}
/// One staged aggregate, bounded by the original book/output quotas. The host
/// keeps at most its configured count; preparing one never signs or writes.
pub struct HelloCandidate {
    id: HelloOfferId,
    region: [u8; SIGNED_PAYLOAD_LEN],
    expiry: AbsoluteTime,
    message: Option<Vec<u8>>,
    phase: Phase,
    live: bool,
}
impl HelloCandidate {
    /// Fallibly reserve all retained bytes before a PILS operation is admitted.
    /// An empty set is a managed-record withdrawal, not a future-TTL empty public
    /// HELLO: official `message_expiration` reports zero for an empty112B message.
    pub fn prepare(
        set: Publication<'_>,
        authority: Authority,
        now: u64,
        bounds: PublicationBounds,
        maximum_records: usize,
        profile: SignatureProfile,
    ) -> Result<Self, Error> {
        let expiry = AbsoluteTime::from_micros(
            now.checked_add(HELLO_TTL)
                .filter(|end| *end != u64::MAX)
                .ok_or(Error::Overflow)?,
        );
        let addresses = set.addresses(Limits {
            maximum_input_bytes: usize::from(u16::MAX),
            maximum_address_bytes: bounds.address_bytes,
            maximum_addresses: maximum_records,
        })?;
        let length = MESSAGE_FIXED_LEN
            .checked_add(addresses.as_bytes().len())
            .ok_or(Error::Capacity)?;
        // Public PS record is HELLO bytes plus60+10+25, not PILS's72B prefix.
        let record_length = length.checked_add(95).ok_or(Error::Capacity)?;
        if record_length > bounds.hello_record_bytes || record_length > usize::from(u16::MAX) {
            return Err(Error::Capacity);
        }
        let hello = addresses.with_header(BlockHeader {
            peer: authority.peer(),
            signature: EddsaSignature::from_bytes([0; 64]),
            expiration: expiry,
        });
        let region = hello.signed_payload(profile)?;
        let (message, phase) = if addresses.is_empty() {
            (None, Phase::Verified)
        } else {
            let mut frame = Vec::new();
            frame
                .try_reserve_exact(length)
                .map_err(|_| Error::Capacity)?;
            frame.resize(length, 0);
            hello.encode_message(&mut frame)?;
            (Some(frame), Phase::Offered)
        };
        Ok(Self {
            id: HelloOfferId {
                scope: Arc::new(()),
                set: set.id().clone(),
                authority,
            },
            region,
            expiry,
            message,
            phase,
            live: true,
        })
    }
    /// Exact original offer, preserving both its set and physical authority.
    pub fn id(&self) -> &HelloOfferId {
        &self.id
    }
    /// Aggregate address revision captured by this original offer.
    pub fn publication_id(&self) -> &PublicationId {
        &self.id.set
    }
    /// Whether this immutable candidate still describes the desired URI set.
    pub fn matches(&self, set: &Publication<'_>, authority: &Authority) -> bool {
        self.live && self.id.set == *set.id() && self.id.authority == *authority
    }
    /// Exact original 80-byte purpose-7 region shared by signing and verification.
    pub fn signed_region(&self) -> &[u8; SIGNED_PAYLOAD_LEN] {
        &self.region
    }
    /// Expected original signer.
    pub fn peer(&self) -> EddsaPublicKey {
        self.id.authority.peer()
    }
    /// Original pure brand mapped by the runtime to one physical PILS authority.
    pub fn authority(&self) -> &Authority {
        &self.id.authority
    }
    /// Original signed expiration, separate from a local finite refresh deadline.
    pub fn expiry(&self) -> AbsoluteTime {
        self.expiry
    }
    /// Only a nonempty original candidate needs a signature before publication.
    pub fn needs_signature(&self) -> bool {
        self.live && self.phase == Phase::Offered
    }
    /// Note actual original native signing admission exactly once.
    pub fn signing_admitted(&mut self, id: &HelloOfferId) -> Result<(), Error> {
        if self.id != *id || !self.needs_signature() {
            return Err(Error::Stale);
        }
        self.phase = Phase::Issued;
        Ok(())
    }
    /// Verify and attach the actual signature to the prepared frame in place.
    pub fn signed(
        &mut self,
        id: &HelloOfferId,
        peer: EddsaPublicKey,
        signature: EddsaSignature,
    ) -> Result<bool, Error> {
        if self.id != *id || self.phase != Phase::Issued {
            return Err(Error::Stale);
        }
        if peer != self.peer() {
            return Err(Error::Authentication);
        }
        peer.verify(SIGNATURE_PURPOSE, &self.region, &signature)?;
        if !self.live {
            self.phase = Phase::Refused;
            return Ok(false);
        }
        replace_message_signature(self.message.as_mut().ok_or(Error::Stale)?, signature)?;
        self.phase = Phase::Verified;
        Ok(true)
    }
    /// Verified ordinary binary HELLO value, or a managed withdrawal for an empty
    /// original set. None outside Verified; no store/ACK has happened here.
    pub fn projection(&self) -> Option<Option<&[u8]>> {
        (self.live && self.phase == Phase::Verified).then_some(self.message.as_deref())
    }
    /// Original backend admission, independent of actual durable completion.
    pub fn commit_started(&mut self, id: &HelloOfferId) -> Result<(), Error> {
        if self.id != *id || self.phase != Phase::Verified || !self.live {
            return Err(Error::Stale);
        }
        self.phase = Phase::Writing;
        Ok(())
    }
    /// Return the actual original transaction outcome. Unknown cannot be cleared
    /// by preparing another snapshot or by retirement/physical identity loss.
    pub fn commit_finished(
        &mut self,
        id: &HelloOfferId,
        outcome: CommitOutcome,
    ) -> Result<(), Error> {
        self.finish(id, outcome, Phase::Writing)
    }
    /// Resolve the exact original Unknown; a later same-set offer cannot match it.
    pub fn recovered(&mut self, id: &HelloOfferId, outcome: CommitOutcome) -> Result<(), Error> {
        self.finish(id, outcome, Phase::Unknown)
    }
    fn finish(
        &mut self,
        id: &HelloOfferId,
        outcome: CommitOutcome,
        expected: Phase,
    ) -> Result<(), Error> {
        if self.id != *id || self.phase != expected {
            return Err(Error::Stale);
        }
        self.phase = match outcome {
            CommitOutcome::Committed => Phase::Committed,
            CommitOutcome::NotCommitted(_) => Phase::Refused,
            CommitOutcome::Unknown(_) => Phase::Unknown,
        };
        Ok(())
    }
    /// Finite renewal deadline for a known live nonempty managed HELLO. It is
    /// anchored to this candidate's original preparation time and independent
    /// of communicator FOREVER hints. Empty managed withdrawal has no periodic
    /// record to renew. Writing/Unknown never authorize a replacement effect.
    pub fn refresh_deadline(&self) -> Option<u64> {
        (self.live && self.phase == Phase::Committed && self.message.is_some())
            .then(|| self.expiry.as_micros() - HELLO_TTL + REFRESH_CAP)
    }
    /// Retire original intent, keeping any admitted sign/store outcome owned.
    pub fn retire(&mut self) {
        self.live = false;
        if matches!(self.phase, Phase::Offered | Phase::Verified) {
            self.phase = Phase::Refused;
        }
    }
    /// Original sign cancellation requires native cursor drain/retirement first.
    pub fn signing_retired(&mut self, id: &HelloOfferId) -> Result<(), Error> {
        if self.id != *id || self.phase != Phase::Issued {
            return Err(Error::Stale);
        }
        self.phase = Phase::Refused;
        Ok(())
    }
    /// No original admitted operation remains. This says nothing about a still
    /// live prior managed public record or actual remote announcement/delivery.
    pub fn effects_quiescent(&self) -> bool {
        matches!(
            self.phase,
            Phase::Offered | Phase::Verified | Phase::Committed | Phase::Refused
        )
    }
}
