//! Compact selector candidates ordered by fingerprint and durable UID.

use super::{RecordKey, Stored, reserve_rows};
use gnunet_peerstore::Filter;
use gnunet_resources::reclaim_sparse;
use gnunet_types::Error;
use std::{
    hash::{BuildHasher, Hash, RandomState},
    sync::OnceLock,
};

// Mark a batch of removals without moving a member or changing its sort key.
const RETIRED: u64 = 1;

#[derive(Clone, Copy, Hash)]
pub(super) struct Namespace<'a> {
    pub(super) subsystem: &'a [u8],
    pub(super) key: &'a [u8],
}

impl<'a> Namespace<'a> {
    pub(super) fn selected(filter: &Filter<'a>) -> Option<Self> {
        Some(Self {
            subsystem: filter.subsystem?,
            key: filter.key?,
        })
    }
}

pub(super) struct Member {
    fingerprint: u64,
    pub(super) sequence: u64,
}

impl Member {
    fn key(&self) -> (u64, u64) {
        (self.fingerprint & !RETIRED, self.sequence)
    }
}

#[derive(Default)]
pub(super) struct Lookup {
    seed: RandomState,
    peers: Index,
    // A bounded accelerator built on the first lookup that can use it.
    // Allocation refusal keeps the UID scan available.
    namespaces: OnceLock<Option<Index>>,
}

pub(super) struct Membership {
    peer: Member,
    namespace: Option<Member>,
}

fn member(seed: &RandomState, key: impl Hash, sequence: u64) -> Member {
    Member {
        fingerprint: fingerprint(seed, key),
        sequence,
    }
}

fn fingerprint(seed: &RandomState, key: impl Hash) -> u64 {
    seed.hash_one(key) & !RETIRED
}

impl Lookup {
    pub(super) fn from_rows(rows: &[Stored]) -> Result<Self, Error> {
        let seed = RandomState::new();
        let peers = Index::from_rows(rows, |row| member(&seed, row.peer(), row.sequence()))?;
        Ok(Self {
            seed,
            peers,
            namespaces: OnceLock::new(),
        })
    }

    pub(super) fn reserve(&mut self, needed: usize, limit: usize) -> Result<(), Error> {
        reserve_rows(&mut self.peers.members, needed, limit)?;
        if let Some(Some(index)) = self.namespaces.get_mut()
            && reserve_rows(&mut index.members, needed, limit).is_err()
        {
            self.namespaces = OnceLock::from(None);
        }
        Ok(())
    }

    pub(super) fn membership(&self, key: RecordKey<'_>, sequence: u64) -> Membership {
        Membership {
            peer: member(&self.seed, key.peer, sequence),
            namespace: self
                .namespaces
                .get()
                .and_then(Option::as_ref)
                .map(|_| member(&self.seed, key.namespace, sequence)),
        }
    }

    pub(super) fn insert(&mut self, membership: Membership) {
        self.peers.insert(membership.peer);
        if let (Some(member), Some(Some(index))) = (membership.namespace, self.namespaces.get_mut())
        {
            index.insert(member);
        }
    }

    pub(super) fn peer(&self, peer: &[u8], after: u64) -> &[Member] {
        self.peers.after(fingerprint(&self.seed, peer), after)
    }

    pub(super) fn namespace(
        &self,
        rows: &[Stored],
        namespace: Namespace<'_>,
        after: u64,
    ) -> Option<&[Member]> {
        let index = self
            .namespaces
            .get_or_init(|| {
                Index::from_rows(rows, |row| {
                    member(&self.seed, row.namespace(), row.sequence())
                })
                .ok()
            })
            .as_ref()?;
        Some(index.after(fingerprint(&self.seed, namespace), after))
    }

    pub(super) fn existing_namespace(
        &self,
        namespace: Namespace<'_>,
        after: u64,
    ) -> Option<&[Member]> {
        let index = self.namespaces.get()?.as_ref()?;
        Some(index.after(fingerprint(&self.seed, namespace), after))
    }

    /// Select the smaller UID range. Every candidate still needs the full key check.
    pub(super) fn narrower<'a>(
        peer: &'a [Member],
        namespace: impl FnOnce() -> Option<&'a [Member]>,
    ) -> &'a [Member] {
        if peer.len() <= 1 {
            return peer;
        }
        namespace()
            .filter(|rows| rows.len() < peer.len())
            .unwrap_or(peer)
    }

    pub(super) fn retire(&mut self) -> Retirement<'_> {
        Retirement {
            seed: &self.seed,
            peers: self.peers.retire(),
            namespaces: self
                .namespaces
                .get_mut()
                .and_then(Option::as_mut)
                .map(Index::retire),
        }
    }

    pub(super) fn reclaim_capacity(&mut self) {
        reclaim_sparse(&mut self.peers.members);
        if self.peers.members.is_empty() {
            self.namespaces = OnceLock::new();
        } else if let Some(Some(index)) = self.namespaces.get_mut() {
            reclaim_sparse(&mut index.members);
        }
    }
}

#[derive(Default)]
struct Index {
    members: Vec<Member>,
}

impl Index {
    fn from_rows(rows: &[Stored], member: impl FnMut(&Stored) -> Member) -> Result<Self, Error> {
        let mut members = Vec::new();
        members
            .try_reserve_exact(rows.len())
            .map_err(|_| Error::Capacity)?;
        members.extend(rows.iter().map(member));
        members.sort_unstable_by_key(Member::key);
        Ok(Self { members })
    }

    fn insert(&mut self, member: Member) {
        let key = member.key();
        if self.members.last().is_none_or(|tail| tail.key() < key) {
            self.members.push(member);
            return;
        }
        let position = self.members.partition_point(|member| member.key() < key);
        self.members.insert(position, member);
    }

    fn after(&self, fingerprint: u64, sequence: u64) -> &[Member] {
        let start = self
            .members
            .partition_point(|member| member.key() <= (fingerprint, sequence));
        let remaining = &self.members[start..];
        let [first, tail @ ..] = remaining else {
            return remaining;
        };
        if first.fingerprint != fingerprint {
            return &[];
        }
        if tail
            .first()
            .is_none_or(|next| next.fingerprint != fingerprint)
        {
            return &remaining[..1];
        }
        let end = 1 + tail.partition_point(|member| member.fingerprint == fingerprint);
        &remaining[..end]
    }

    fn retire(&mut self) -> Retired<'_> {
        Retired {
            index: self,
            marked: Marked::None,
        }
    }
}

/// Exclusive access keeps marked members hidden until this batch compacts.
pub(super) struct Retirement<'a> {
    seed: &'a RandomState,
    peers: Retired<'a>,
    namespaces: Option<Retired<'a>>,
}

impl Retirement<'_> {
    pub(super) fn mark(&mut self, row: &Stored) {
        self.peers
            .mark(fingerprint(self.seed, row.peer()), row.sequence());
        if let Some(index) = &mut self.namespaces {
            index.mark(fingerprint(self.seed, row.namespace()), row.sequence());
        }
    }
}

struct Retired<'a> {
    index: &'a mut Index,
    marked: Marked,
}

enum Marked {
    None,
    One(usize),
    Many,
}

impl Retired<'_> {
    fn mark(&mut self, fingerprint: u64, sequence: u64) {
        if let Ok(position) = self
            .index
            .members
            .binary_search_by_key(&(fingerprint, sequence), Member::key)
        {
            self.index.members[position].fingerprint |= RETIRED;
            self.marked = match self.marked {
                Marked::None => Marked::One(position),
                _ => Marked::Many,
            };
        }
    }
}

impl Drop for Retired<'_> {
    fn drop(&mut self) {
        match self.marked {
            Marked::None => {}
            Marked::One(position) => {
                self.index.members.remove(position);
            }
            Marked::Many => self
                .index
                .members
                .retain(|member| member.fingerprint & RETIRED == 0),
        }
    }
}
