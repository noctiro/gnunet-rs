//! Live UID directory and its compact secondary index.

mod keys;
mod selection;

use super::{Error, Mutation, Stored, codec, rows::Rows};
use gnunet_datastore::backend::Usage;
use gnunet_types::Error as ProtocolError;
use keys::Keys;
use std::collections::HashMap;

pub(super) struct Index {
    pub(super) sequence: u64,
    pub(super) highwater: u64,
    pub(super) usage: Usage,
    rows: Rows,
    keys: Keys,
}

pub(super) struct Change<'ops> {
    highwater: u64,
    kind: Kind<'ops>,
}

pub(super) enum Published<'row> {
    Clear,
    Upsert,
    Remove(&'row Stored),
}

enum Kind<'ops> {
    Clear,
    Batch {
        upsert: Option<Upsert<'ops>>,
        deletes: &'ops [u64],
    },
}

enum Upsert<'ops> {
    Insert(&'ops Stored),
    Replace(&'ops Stored),
}

pub(super) struct MapTrim<T>(Option<HashMap<u64, T>>);

impl<T> MapTrim<T> {
    pub(super) fn publish(self, map: &mut HashMap<u64, T>) {
        if let Some(mut smaller) = self.0
            && map.len() <= smaller.capacity()
        {
            smaller.extend(map.drain());
            *map = smaller;
        }
    }
}

impl<'ops> Change<'ops> {
    pub(super) fn prepare_trim<T>(&self, rows: usize, map: &HashMap<u64, T>) -> MapTrim<T> {
        let Kind::Batch {
            upsert: None,
            deletes,
        } = &self.kind
        else {
            return MapTrim(None);
        };
        let remaining = rows.saturating_sub(deletes.len());
        if deletes.is_empty() || remaining > deletes.len() || remaining.max(4) > map.capacity() / 4
        {
            return MapTrim(None);
        }
        let mut smaller = HashMap::with_hasher(map.hasher().clone());
        MapTrim(smaller.try_reserve(remaining * 2).ok().map(|()| smaller))
    }

    pub(super) fn upsert(&self) -> Option<&'ops Stored> {
        match &self.kind {
            Kind::Batch {
                upsert: Some(Upsert::Insert(row) | Upsert::Replace(row)),
                ..
            } => Some(row),
            _ => None,
        }
    }

    pub(super) fn new_row(&self) -> Option<&'ops Stored> {
        match &self.kind {
            Kind::Batch {
                upsert: Some(Upsert::Insert(row)),
                ..
            } => Some(row),
            _ => None,
        }
    }
}

impl Index {
    pub(super) fn empty() -> Self {
        Self {
            sequence: 0,
            highwater: 0,
            usage: Usage::default(),
            rows: Rows::default(),
            keys: Keys::default(),
        }
    }

    pub(super) fn from_snapshot(snapshot: codec::Snapshot) -> Result<Self, Error> {
        let (sequence, highwater, rows, usage) = snapshot.into_parts();
        Self::from_rows(sequence, highwater, rows, usage)
    }

    pub(super) fn from_rows(
        sequence: u64,
        highwater: u64,
        rows: Rows,
        usage: Usage,
    ) -> Result<Self, Error> {
        let mut keys = Keys::default();
        for row in rows.iter() {
            keys.prepare_insert(&rows, row)?.publish();
        }
        Ok(Self {
            sequence,
            highwater,
            usage,
            rows,
            keys,
        })
    }

    pub(super) fn rows(&self) -> &Rows {
        &self.rows
    }

    pub(super) fn key_rows<'a>(&'a self, key: &[u8; 64]) -> impl Iterator<Item = &'a Stored> {
        self.keys
            .candidates(key)
            .map_or(&[][..], keys::Bucket::uids)
            .iter()
            .filter_map(|uid| self.rows.get(*uid))
            .filter(move |row| row.meta.key == *key)
    }

    pub(super) fn duplicate<E>(
        &self,
        key: &[u8; 64],
        value: &[u8],
        matches: impl FnMut(&Stored) -> Result<bool, E>,
    ) -> Result<Option<Stored>, E> {
        use sha2::{Digest, Sha256};
        self.duplicate_with_digest(key, value.len(), &Sha256::digest(value).into(), matches)
    }

    pub(super) fn duplicate_with_digest<E>(
        &self,
        key: &[u8; 64],
        size: usize,
        digest: &[u8; 32],
        mut matches: impl FnMut(&Stored) -> Result<bool, E>,
    ) -> Result<Option<Stored>, E> {
        for row in self.key_rows(key) {
            if row.len == size as u64 && row.digest == *digest && matches(row)? {
                return Ok(Some(*row));
            }
        }
        Ok(None)
    }

    pub(super) fn validate<'ops>(
        &self,
        mutation: Mutation<'ops>,
        highwater: u64,
        max_transaction_ops: usize,
    ) -> Result<Change<'ops>, Error> {
        if highwater < self.highwater {
            return Err(malformed("uid-regression"));
        }
        let Mutation::Batch { upsert, deletes } = mutation else {
            return Ok(Change {
                highwater,
                kind: Kind::Clear,
            });
        };
        if mutation.operation_count() > max_transaction_ops {
            return Err(Error::protocol(
                "transaction-capacity",
                ProtocolError::Capacity,
            ));
        }
        let upsert = if let Some(row) = upsert {
            if !row.valid_for(highwater) {
                return Err(malformed("row-shape"));
            }
            let upsert = match self.rows.get(row.meta.uid) {
                Some(old) => {
                    if old.len != row.len
                        || old.digest != row.digest
                        || old.meta.key != row.meta.key
                        || old.meta.kind != row.meta.kind
                        || old.meta.anonymity != row.meta.anonymity
                    {
                        return Err(malformed("uid-identity"));
                    }
                    Upsert::Replace(row)
                }
                None if row.meta.uid > self.highwater => Upsert::Insert(row),
                None => return Err(malformed("uid-reuse")),
            };
            Some(upsert)
        } else {
            None
        };
        let mut last = 0;
        for &uid in deletes {
            if uid <= last || uid > highwater {
                return Err(malformed("transaction-order"));
            }
            last = uid;
        }
        let kind = if upsert.is_none()
            && deletes.len() > 1
            && deletes.len() == self.rows.len()
            && self
                .rows
                .iter()
                .map(|row| row.meta.uid)
                .eq(deletes.iter().copied())
        {
            Kind::Clear
        } else {
            Kind::Batch { upsert, deletes }
        };
        Ok(Change { highwater, kind })
    }

    pub(super) fn transact(
        &mut self,
        change: Change<'_>,
        sequence: u64,
        max_records: usize,
        publish: impl FnMut(Published<'_>),
        persist: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.transact_with(change, sequence, max_records, publish, persist)
    }

    /// Reserve the index insertion before persistence. Success installs the
    /// changes without allocating; failure leaves the live rows unchanged.
    pub(super) fn transact_with<E: From<Error>>(
        &mut self,
        change: Change<'_>,
        sequence: u64,
        max_records: usize,
        mut publish: impl FnMut(Published<'_>),
        persist: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let removals = self.keys.prepare_removals(&change, self.rows.len())?;
        match change.kind {
            Kind::Clear => {
                persist()?;
                self.rows = Rows::default();
                self.keys = Keys::default();
                self.usage = Usage::default();
                publish(Published::Clear);
            }
            Kind::Batch { upsert, deletes } => {
                match upsert {
                    Some(Upsert::Insert(row)) => {
                        // A put may temporarily append one row before applying
                        // the deletions in the same transaction.
                        if self.rows.len() > max_records {
                            return Err(
                                Error::protocol("index-capacity", ProtocolError::Capacity).into()
                            );
                        }
                        let entries = self
                            .usage
                            .entries
                            .checked_add(1)
                            .ok_or_else(usage_overflow)?;
                        let value_bytes = self
                            .usage
                            .value_bytes
                            .checked_add(row.len)
                            .ok_or_else(usage_overflow)?;
                        let entry = self.keys.prepare_insert(&self.rows, row)?;
                        let append = self.rows.prepare_append(*row).map_err(|_| {
                            Error::protocol("index-allocation", ProtocolError::Capacity)
                        })?;
                        persist()?;
                        entry.publish();
                        append.publish();
                        self.usage = Usage {
                            entries,
                            value_bytes,
                        };
                        publish(Published::Upsert);
                    }
                    Some(Upsert::Replace(row)) => {
                        let replacement = self.rows.prepare_replace(*row).ok_or_else(|| {
                            Error::protocol("index-replacement", ProtocolError::Conflict)
                        })?;
                        persist()?;
                        replacement.publish();
                        publish(Published::Upsert);
                    }
                    None => persist()?,
                }
                if let Some(mut removals) = removals {
                    self.rows.delete_sorted(deletes.iter().copied(), |row| {
                        publish(Published::Remove(row));
                        self.usage.entries -= 1;
                        self.usage.value_bytes -= row.len;
                        removals.remove(&mut self.keys, row);
                    });
                    removals.publish(&mut self.keys);
                }
            }
        }
        self.sequence = sequence;
        self.highwater = change.highwater;
        Ok(())
    }
}

fn malformed(stage: &'static str) -> Error {
    Error::protocol(stage, ProtocolError::Malformed)
}

fn usage_overflow() -> Error {
    Error::protocol("index-usage", ProtocolError::Overflow)
}
