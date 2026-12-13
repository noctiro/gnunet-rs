//! Compact candidate index; the UID directory owns every complete key.

use super::{Change, Error, Kind, MapTrim, ProtocolError, Rows, Stored};
use std::{
    collections::{
        HashMap,
        hash_map::{Entry, VacantEntry},
    },
    hash::BuildHasher,
    slice,
};

#[derive(Default)]
pub(super) struct Keys {
    buckets: HashMap<u64, Bucket>,
    #[cfg(test)]
    collide: bool,
}

pub(super) enum Bucket {
    One(u64),
    Many { uids: Vec<u64>, mixed: bool },
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Member {
    fingerprint: u64,
    uid: u64,
}

pub(super) struct Removals {
    grouped: Option<Vec<Member>>,
    trim: MapTrim<Bucket>,
}

impl Removals {
    pub(super) fn remove(&mut self, keys: &mut Keys, row: &Stored) {
        let fingerprint = keys.fingerprint(&row.meta.key);
        let uid = row.meta.uid;
        if let Some(grouped) = &mut self.grouped {
            grouped.push(Member { fingerprint, uid });
        } else if let Entry::Occupied(mut entry) = keys.buckets.entry(fingerprint)
            && !entry.get_mut().remove(uid)
        {
            entry.remove();
        }
    }

    pub(super) fn publish(self, keys: &mut Keys) {
        if let Some(mut grouped) = self.grouped {
            grouped.sort_unstable();
            for group in grouped.chunk_by(|left, right| left.fingerprint == right.fingerprint) {
                if let Entry::Occupied(mut entry) = keys.buckets.entry(group[0].fingerprint)
                    && !entry.get_mut().remove_group(group)
                {
                    entry.remove();
                }
            }
        }
        self.trim.publish(&mut keys.buckets);
    }
}

impl Bucket {
    pub(super) fn uids(&self) -> &[u64] {
        match self {
            Self::One(uid) => slice::from_ref(uid),
            Self::Many { uids, .. } => uids,
        }
    }

    /// Every member has the same full key. A collision can conservatively
    /// remain mixed after deletion until the bucket becomes a singleton.
    pub(super) fn uniform(&self) -> bool {
        !matches!(self, Self::Many { mixed: true, .. })
    }

    fn compact(&mut self) -> bool {
        match self.uids() {
            [] => false,
            [uid] => {
                *self = Self::One(*uid);
                true
            }
            _ => true,
        }
    }

    fn remove(&mut self, uid: u64) -> bool {
        match self {
            Self::One(member) => *member != uid,
            Self::Many { uids, .. } => {
                if let Ok(position) = uids.binary_search(&uid) {
                    uids.remove(position);
                }
                self.compact()
            }
        }
    }

    fn remove_group(&mut self, group: &[Member]) -> bool {
        if let [member] = group {
            return self.remove(member.uid);
        }
        match self {
            Self::One(uid) => group
                .binary_search_by_key(uid, |member| member.uid)
                .is_err(),
            Self::Many { uids, .. } => {
                let mut removed = group.iter().peekable();
                uids.retain(|uid| {
                    while removed.peek().is_some_and(|member| member.uid < *uid) {
                        removed.next();
                    }
                    removed.next_if(|member| member.uid == *uid).is_none()
                });
                self.compact()
            }
        }
    }
}

/// Owns all space for one new member, plus an exclusive borrow of its actual
/// slot. Dropping it leaves the same live members; publishing cannot allocate.
pub(super) enum Insert<'a> {
    First(VacantEntry<'a, u64, Bucket>, u64),
    Promote {
        original: &'a mut Bucket,
        replacement: Bucket,
    },
    Append {
        uids: &'a mut Vec<u64>,
        mixed: &'a mut bool,
        uid: u64,
        new_mixed: bool,
    },
}

impl Insert<'_> {
    pub(super) fn publish(self) {
        match self {
            Self::First(entry, uid) => {
                entry.insert(Bucket::One(uid));
            }
            Self::Promote {
                original,
                replacement,
            } => *original = replacement,
            Self::Append {
                uids,
                mixed,
                uid,
                new_mixed,
            } => {
                uids.push(uid);
                *mixed = new_mixed;
            }
        }
    }
}

impl Keys {
    fn fingerprint(&self, key: &[u8; 64]) -> u64 {
        #[cfg(test)]
        if self.collide {
            return 0;
        }
        self.buckets.hasher().hash_one(key)
    }

    pub(super) fn candidates(&self, key: &[u8; 64]) -> Option<&Bucket> {
        self.buckets.get(&self.fingerprint(key))
    }

    pub(super) fn prepare_insert(
        &mut self,
        rows: &Rows,
        row: &Stored,
    ) -> Result<Insert<'_>, Error> {
        let fingerprint = self.fingerprint(&row.meta.key);
        if self.buckets.len() == self.buckets.capacity() && !self.buckets.contains_key(&fingerprint)
        {
            self.buckets
                .try_reserve(1)
                .map_err(|_| capacity("key-index-allocation"))?;
        }
        let uid = row.meta.uid;
        let original = match self.buckets.entry(fingerprint) {
            Entry::Vacant(entry) => return Ok(Insert::First(entry, uid)),
            Entry::Occupied(entry) => entry.into_mut(),
        };
        let mixed = if original.uniform() {
            let first = original
                .uids()
                .first()
                .and_then(|uid| rows.get(*uid))
                .ok_or_else(|| Error::protocol("key-index-member", ProtocolError::Conflict))?;
            first.meta.key != row.meta.key
        } else {
            true
        };
        match original {
            Bucket::One(first) => {
                let mut uids = Vec::new();
                uids.try_reserve_exact(2)
                    .map_err(|_| capacity("key-values-allocation"))?;
                uids.extend([*first, uid]);
                Ok(Insert::Promote {
                    original,
                    replacement: Bucket::Many { uids, mixed },
                })
            }
            Bucket::Many {
                uids,
                mixed: old_mixed,
            } => {
                uids.try_reserve(1)
                    .map_err(|_| capacity("key-values-allocation"))?;
                Ok(Insert::Append {
                    uids,
                    mixed: old_mixed,
                    uid,
                    new_mixed: mixed,
                })
            }
        }
    }

    pub(super) fn prepare_removals(
        &self,
        change: &Change<'_>,
        rows: usize,
    ) -> Result<Option<Removals>, Error> {
        let Kind::Batch { deletes, .. } = &change.kind else {
            return Ok(None);
        };
        if deletes.is_empty() {
            return Ok(None);
        }
        let grouped =
            if deletes.len() > 1 && (self.buckets.len() < rows || change.new_row().is_some()) {
                let mut members = Vec::new();
                members
                    .try_reserve_exact(deletes.len())
                    .map_err(|_| capacity("index-delete-allocation"))?;
                Some(members)
            } else {
                None
            };
        Ok(Some(Removals {
            grouped,
            trim: change.prepare_trim(rows, &self.buckets),
        }))
    }

    #[cfg(test)]
    pub(super) fn with_collisions() -> Self {
        Self {
            collide: true,
            ..Self::default()
        }
    }
}

fn capacity(stage: &'static str) -> Error {
    Error::protocol(stage, ProtocolError::Capacity)
}
