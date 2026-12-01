//! Durable member lineage and exact signing intervals, independent of working slots.

#[cfg(feature = "alloc")]
use super::index::IndexedRoom;
use super::{ArchiveSink, CommittedGraphPage, Decoder, Encoder};
use crate::{
    ContactKey, Error, Hash, PublicKey, SessionPhase, ShortHash,
    epoch::members::CONTACT_BYTES,
    state::{Owner, SessionKey, SessionReadBounds, SessionRow, SessionSigner, SessionTransition},
    wire::{self, body::Body, message::Message},
};
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct SessionFact {
    pub(super) key: SessionKey,
    pub(super) contact: ContactKey,
    pub(super) id: ShortHash,
    pub(super) public: PublicKey,
    pub(super) hpke: PublicKey,
    pub(super) entry_hpke: PublicKey,
    pub(super) known_from: u64,
    pub(super) first_bound: Hash,
    pub(super) last_bound: Hash,
    pub(super) transition: Option<SessionTransition>,
}

impl SessionFact {
    pub(super) const fn working(row: &SessionRow) -> Self {
        Self {
            key: row.key,
            contact: row.contact,
            id: row.id,
            public: row.public,
            hpke: row.hpke,
            entry_hpke: row.entry_hpke,
            known_from: row.known_from,
            first_bound: row.first_bound,
            last_bound: row.last_bound,
            transition: row.transition,
        }
    }

    pub(super) const fn owner(self) -> Owner {
        Owner {
            contact: self.contact,
            session: self.key,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct SettledSession {
    pub(super) fact: SessionFact,
    pub(super) completed_at: NonZeroU64,
}

// Fixed-width rows keep the caller-owned page view searchable without another index.
pub(super) const SESSION_BYTES: usize = 4 * size_of::<u64>()
    + CONTACT_BYTES
    + size_of::<ShortHash>()
    + 3 * size_of::<PublicKey>()
    + 3 * size_of::<Hash>();

impl SettledSession {
    pub(crate) const fn key(&self) -> SessionKey {
        self.fact.key
    }

    pub(crate) fn matches_signer(self, owner: Owner, public: PublicKey) -> bool {
        self.fact.owner() == owner && self.fact.public == public
    }

    pub(crate) const fn transition(self) -> Option<SessionTransition> {
        self.fact.transition
    }

    pub(super) fn from_working(row: &SessionRow) -> Option<Self> {
        if row.original_phase() != SessionPhase::Completed || row.phase != SessionPhase::Completed {
            return None;
        }
        let value = Self {
            fact: SessionFact::working(row),
            completed_at: NonZeroU64::new(row.completed_at?)?,
        };
        value.check_bounds(u64::MAX).ok()?;
        Some(value)
    }

    pub(super) fn key_at(bytes: &[u8; SESSION_BYTES]) -> Result<SessionKey, Error> {
        let mut decoder = Decoder::new(bytes);
        SessionKey::from_parts(decoder.u64()?, decoder.u64()?)
    }

    pub(super) fn read(bytes: &[u8; SESSION_BYTES], through: u64) -> Result<Self, Error> {
        let mut r = Decoder::new(bytes);
        let key = SessionKey::from_parts(r.u64()?, r.u64()?)?;
        let contact = r.contact()?;
        let id = r.array()?;
        let public = r.array()?;
        wire::PublicKey::new(&public)?;
        let hpke = r.array()?;
        let entry_hpke = r.array()?;
        wire::keys::HpkePublicKey::new(&hpke)?;
        wire::keys::HpkePublicKey::new(&entry_hpke)?;
        let known_from = r.u64()?;
        let completed_at = NonZeroU64::new(r.u64()?).ok_or(Fault::Malformed)?;
        let first_bound = r.array()?;
        let last_bound = r.array()?;
        let anchor = r.array()?;
        r.end()?;
        let value = Self {
            fact: SessionFact {
                key,
                contact,
                id,
                public,
                hpke,
                entry_hpke,
                known_from,
                first_bound,
                last_bound,
                transition: (anchor != [0; 64]).then_some(SessionTransition { anchor }),
            },
            completed_at,
        };
        value.check_bounds(through)?;
        Ok(value)
    }

    pub(super) fn write(self, w: &mut Encoder<impl ArchiveSink>) -> Result<(), Error> {
        let fact = self.fact;
        w.u64(fact.key.lineage())?;
        w.u64(fact.key.generation())?;
        w.contact(fact.contact)?;
        w.raw(&fact.id)?;
        w.raw(&fact.public)?;
        w.raw(&fact.hpke)?;
        w.raw(&fact.entry_hpke)?;
        w.u64(fact.known_from)?;
        w.u64(self.completed_at.get())?;
        w.raw(&fact.first_bound)?;
        w.raw(&fact.last_bound)?;
        w.raw(&fact.transition.map_or([0; 64], |edge| edge.anchor))
    }

    fn check_bounds(self, through: u64) -> Result<(), Error> {
        let fact = self.fact;
        if fact.known_from == 0
            || fact.known_from > self.completed_at.get()
            || self.completed_at.get() > through
            || fact.first_bound == [0; 64]
            || fact.last_bound == [0; 64]
            || fact.transition.is_some_and(|edge| edge.anchor == [0; 64])
        {
            return Err(Fault::Malformed.into());
        }
        Ok(())
    }

    pub(crate) const fn signer(self) -> SessionSigner {
        SessionSigner {
            owner: self.fact.owner(),
            id: self.fact.id,
            bounds: SessionReadBounds::new(self.fact.known_from, Some(self.completed_at.get())),
            phase: SessionPhase::Completed,
            working: None,
            terminal: self.fact.transition.is_none(),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum ArchivedSessions<'a> {
    #[default]
    Empty,
    Pages {
        key: &'a Hash,
        pages: &'a [CommittedGraphPage<'a, 'a>],
    },
    #[cfg(feature = "alloc")]
    Index(&'a IndexedRoom),
}

impl<'a> ArchivedSessions<'a> {
    pub(crate) fn find(self, key: SessionKey) -> Result<Option<SettledSession>, Error> {
        #[cfg(feature = "alloc")]
        if let Self::Index(room) = self {
            return Ok(room.settled(key));
        }
        for page in self.pages() {
            if let Some(row) = page.session(key)? {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    pub(crate) fn latest(self, lineage: u64) -> Result<Option<SettledSession>, Error> {
        #[cfg(feature = "alloc")]
        if let Self::Index(room) = self {
            return Ok(room.latest_settled(lineage));
        }
        let mut latest: Option<SettledSession> = None;
        for page in self.pages() {
            if let Some(row) = page.latest_session(lineage)?
                && latest.is_none_or(|old| old.fact.key < row.fact.key)
            {
                latest = Some(row);
            }
        }
        Ok(latest)
    }

    fn pages(self) -> impl Iterator<Item = &'a CommittedGraphPage<'a, 'a>> {
        let (key, pages) = match self {
            Self::Pages { key, pages } => (Some(key), pages),
            _ => (None, &[][..]),
        };
        pages
            .iter()
            .filter(move |page| Some(page.identity().room()) == key)
    }

    pub(super) fn facts(self) -> impl Iterator<Item = Result<SettledSession, Error>> + 'a {
        let facts = self.pages().flat_map(CommittedGraphPage::sessions);
        #[cfg(feature = "alloc")]
        let facts = facts.chain(
            match self {
                Self::Index(room) => Some(room),
                _ => None,
            }
            .into_iter()
            .flat_map(IndexedRoom::settled_sessions)
            .map(Ok),
        );
        facts
    }
}

/// Body fields retained only for a verified KEY or ID transition anchor.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct TransitionProof {
    sender: ShortHash,
    change: TransitionChange,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TransitionChange {
    Key { public: PublicKey, hpke: PublicKey },
    Id(ShortHash),
}

impl TransitionProof {
    pub(super) fn from_message(message: Message<'_>) -> Option<Self> {
        let change = match message.body() {
            Body::Key {
                public_key,
                hpke_key,
            } => TransitionChange::Key {
                public: *public_key.as_bytes(),
                hpke: *hpke_key.as_bytes(),
            },
            Body::Id { id } => TransitionChange::Id(*id),
            _ => return None,
        };
        Some(Self {
            sender: *message.header().sender_id,
            change,
        })
    }

    pub(super) fn matches(self, old: SessionFact, new: SessionFact) -> bool {
        self.sender == old.id
            && match self.change {
                TransitionChange::Key { public, hpke } => {
                    public == new.public && hpke == new.entry_hpke && old.id == new.id
                }
                TransitionChange::Id(id) => {
                    id == new.id && old.public == new.public && old.hpke == new.entry_hpke
                }
            }
    }
}
