//! Bounded ownership and admission for private recipient keys.

use super::MemberRecipient;
use crate::{
    Core, Error, MemberSession, PublicKey, SessionPhase, Source, SourceRole,
    crypto::{self, EcdhePublic, EcdheSecret},
    graph::owner,
    room_history::DecryptionQueue,
    state::RoomRow,
    storage::{RetainedBudget, RetainedCharge},
    wire::records::Record,
};
use alloc::vec::Vec;
use core::{fmt, mem::size_of};
use gnunet_types::Error as Fault;
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub(super) enum KeyOrigin {
    Member(MemberRecipient),
    Zone(PublicKey),
    Ambiguous,
}

pub(crate) struct RecipientKey {
    pub(crate) secret: EcdheSecret,
    pub(super) public: EcdhePublic,
    pub(super) origin: KeyOrigin,
}

impl KeyOrigin {
    fn merge(&mut self, incoming: Self) {
        // Reused keys still decrypt PRIVATE but cannot identify a unique recipient.
        *self = match (*self, incoming) {
            (Self::Member(member), Self::Member(other))
                if member.owner.contact == other.owner.contact && member.public == other.public =>
            {
                return;
            }
            (Self::Member(member), Self::Zone(public)) if member.public == public => return,
            (Self::Zone(public), Self::Member(member)) if member.public == public => {
                Self::Member(member)
            }
            (Self::Zone(public), Self::Zone(other)) if public == other => return,
            (Self::Ambiguous, _) => return,
            _ => Self::Ambiguous,
        };
    }
}

#[derive(Default)]
pub(crate) struct RecipientKeys {
    keys: Vec<RecipientKey>,
    limit: usize,
}

impl RecipientKeys {
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            keys: Vec::new(),
            limit,
        }
    }

    pub(crate) fn iter(&self) -> core::slice::Iter<'_, RecipientKey> {
        self.keys.iter()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub(crate) fn bytes(&self) -> Result<usize, Error> {
        Self::capacity_bytes(self.keys.capacity())
    }

    fn capacity_bytes(capacity: usize) -> Result<usize, Error> {
        capacity
            .checked_mul(size_of::<RecipientKey>())
            .ok_or_else(|| Fault::Overflow.into())
    }

    fn stage<'core>(
        &'core mut self,
        public: EcdhePublic,
        budget: RetainedBudget<'core>,
    ) -> Result<AdmissionSlot<'core>, Error> {
        if let Some(index) = self.keys.iter().position(|key| key.public == public) {
            return Ok(AdmissionSlot::Duplicate(&mut self.keys[index].origin));
        }
        let len = self.keys.len();
        if len >= self.limit {
            return Err(Fault::Capacity.into());
        }
        let capacity = self.keys.capacity();
        if len < capacity {
            return Ok(AdmissionSlot::Vacant(&mut self.keys));
        }
        let minimum = len + 1;
        let affordable = capacity.saturating_add(budget.remaining() / size_of::<RecipientKey>());
        let target = capacity
            .saturating_mul(2)
            .max(minimum)
            .min(self.limit)
            .min(affordable);
        if target < minimum {
            return Err(Fault::Capacity.into());
        }
        let mut replacement = Vec::new();
        replacement
            .try_reserve_exact(target)
            .map_err(|_| Fault::Capacity)?;
        let bytes = Self::capacity_bytes(replacement.capacity() - capacity)?;
        let charge = budget.stage(bytes)?;
        Ok(AdmissionSlot::Grow {
            current: &mut self.keys,
            replacement,
            charge,
        })
    }
}

enum AdmissionSlot<'core> {
    Duplicate(&'core mut KeyOrigin),
    Vacant(&'core mut Vec<RecipientKey>),
    Grow {
        current: &'core mut Vec<RecipientKey>,
        replacement: Vec<RecipientKey>,
        charge: RetainedCharge<'core>,
    },
}

struct KeyStorage<'core> {
    slot: AdmissionSlot<'core>,
    decryption: Option<&'core mut DecryptionQueue>,
}

impl<'core> KeyStorage<'core> {
    fn stage(
        room: &'core mut RoomRow<'_>,
        public: EcdhePublic,
        budget: RetainedBudget<'core>,
    ) -> Result<Self, Error> {
        Ok(Self {
            slot: room.queues.hpke_keys.stage(public, budget)?,
            decryption: room.history.decryption(),
        })
    }
}

/// A recipient key that could not be staged. The caller still owns the exact input.
pub struct RejectedRecipientKey {
    /// The original validation or capacity error.
    pub error: Error,
    /// The input key, available for retry.
    pub key: EcdheSecret,
}

impl fmt::Debug for RejectedRecipientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RejectedRecipientKey")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Validated recipient storage held across optional provider admission. Dropping
/// this value releases the input and any staged storage without changing the room.
#[must_use = "commit the admission or recover the input key"]
pub struct RecipientKeyAdmission<'core> {
    storage: KeyStorage<'core>,
    key: RecipientKey,
}

impl RecipientKeyAdmission<'_> {
    /// Borrow the exact input for sealing to a caller-owned key store.
    pub const fn key(&self) -> &EcdheSecret {
        &self.key.secret
    }

    /// Its validated HPKE public key.
    pub const fn public_key(&self) -> EcdhePublic {
        self.key.public
    }

    /// Abandon the admission and recover the unchanged original key.
    pub fn into_key(self) -> EcdheSecret {
        self.key.secret
    }

    /// Retain the key or merge its provenance with an existing key. Returns
    /// whether this added a new decryption capability.
    pub fn commit(self) -> bool {
        let installed = match self.storage.slot {
            AdmissionSlot::Duplicate(origin) => {
                origin.merge(self.key.origin);
                false
            }
            AdmissionSlot::Vacant(keys) => {
                keys.push(self.key);
                true
            }
            AdmissionSlot::Grow {
                current,
                mut replacement,
                charge,
            } => {
                // Moving into a fresh vector permits erasing the old backing
                // after the move. A realloc could free it before we erase it.
                for key in current.drain(..) {
                    replacement.push(key);
                }
                current.spare_capacity_mut().zeroize();
                replacement.push(self.key);
                *current = replacement;
                charge.commit();
                true
            }
        };
        if installed && let Some(decryption) = self.storage.decryption {
            decryption.wake_private();
        }
        installed
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Validate the current local member's advertised key and stage its storage.
    /// The room and its retained byte charge change only on commit.
    ///
    /// # Errors
    /// Returns the input with a stale member, key ownership or capacity error.
    pub fn stage_recipient_key(
        &mut self,
        member: MemberSession<'id>,
        key: EcdheSecret,
    ) -> Result<RecipientKeyAdmission<'_>, RejectedRecipientKey> {
        let (storage, public, origin) = match self.stage_member_key(member, &key) {
            Ok(staged) => staged,
            Err(error) => return Err(RejectedRecipientKey { error, key }),
        };
        Ok(RecipientKeyAdmission {
            storage,
            key: RecipientKey {
                secret: key,
                public,
                origin: KeyOrigin::Member(origin),
            },
        })
    }

    fn stage_member_key(
        &mut self,
        member: MemberSession<'id>,
        key: &EcdheSecret,
    ) -> Result<(KeyStorage<'_>, EcdhePublic, MemberRecipient), Error> {
        self.check_member(member)?;
        let row = self.rooms.get_mut(member.room)?;
        let session = row.sessions.get(member.slot)?;
        if !self.mode.is_client()
            || row.local_session() != Some(member.slot)
            || !self.contacts.get(session.contact)?.local
            || session.phase != SessionPhase::Active
        {
            return Err(Error::Permission);
        }
        let public = key.public_key();
        if public.as_bytes() != &session.hpke[4..] {
            return Err(Error::Permission);
        }
        let origin = MemberRecipient::new(owner(session), session.public);
        let budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        Ok((KeyStorage::stage(row, public, budget)?, public, origin))
    }

    /// Register a key for the current local member without a separate provider step.
    /// Use [`Self::stage_recipient_key`] to recover the input on refusal.
    ///
    /// # Errors
    /// Rejects a stale member, a key that does not belong to the member or insufficient capacity.
    pub fn retain_recipient_key(
        &mut self,
        member: MemberSession<'id>,
        key: EcdheSecret,
    ) -> Result<(), Error> {
        self.stage_recipient_key(member, key)
            .map_err(|rejected| rejected.error)?
            .commit();
        Ok(())
    }

    /// Recover historical decryption capability from an authorized private-zone
    /// record. The caller must bind its original NAMESTORE query or monitor,
    /// zone, source, room and deadline. This grants no membership or send rights.
    /// Returns whether the authenticated record added a new key.
    ///
    /// # Errors
    /// Rejects stale or mismatched source and zone, invalid records or insufficient capacity.
    pub fn recover_encryption_record(
        &mut self,
        source: Source<'id>,
        zone_public: PublicKey,
        root: &crypto::records::RecordSecret,
        record: Record<'_>,
    ) -> Result<bool, Error> {
        self.check_source(source)?;
        let row = self.rooms.get_mut(source.room)?;
        let src = row.sources.get(source.slot)?;
        let Record::EncryptionKey { room_key, .. } = record else {
            return Err(Fault::InvalidInput.into());
        };
        if !self.mode.is_client()
            || src.role != SourceRole::Client
            || !src.create_written
            || src.public != Some(zone_public)
            || row.local_public != Some(zone_public)
            || *room_key != row.key
        {
            return Err(Error::Permission);
        }
        // Even a duplicate must come from a fully authenticated record.
        let secret = crypto::records::open_encryption_record(root, record)?;
        let public = secret.public_key();
        let budget = RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        Ok(RecipientKeyAdmission {
            storage: KeyStorage::stage(row, public, budget)?,
            key: RecipientKey {
                secret,
                public,
                origin: KeyOrigin::Zone(zone_public),
            },
        }
        .commit())
    }
}
