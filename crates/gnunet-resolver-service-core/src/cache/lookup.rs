//! Cache row selection and admission of responses without expiry or alias work.

use super::{
    Cache, CacheRecord, Hit, NameRef, RecordMeta,
    index::{BucketId, Dynamic, LookupProbe},
};
use crate::pool::{BlobId, BytePool};
use gnunet_dns::{AbsoluteTime, Type};
use gnunet_types::Error;

#[derive(Clone, Copy, Default)]
pub(crate) struct Recency(Option<BucketId>);

impl Recency {
    pub(crate) const fn matched(self) -> bool {
        self.0.is_some()
    }
}

pub(super) fn publish_recency(
    dynamic: &mut Dynamic<'_>,
    [Recency(original), Recency(search)]: [Recency; 2],
) -> Result<(), Error> {
    dynamic.promote_lookup(original, search)
}

pub(crate) enum ReadyLookup {
    Rows(Recency),
    Miss(Recency),
    Deferred,
}

enum BucketAnswer {
    Rows,
    Miss,
    Alias(BlobId),
}

pub(super) fn type_matches(kind: u16, desired: u16) -> bool {
    match Type(kind) {
        Type::A | Type::AAAA => desired == kind || desired == Type::ALL.0,
        Type::CNAME | Type::PTR => desired == kind,
        _ => false,
    }
}

pub(super) fn record_matches(
    row: CacheRecord,
    name: NameRef<'_>,
    desired: u16,
    pool: &BytePool<'_>,
) -> Result<bool, Error> {
    Ok(type_matches(row.kind, desired) && pool.get_key(row.owner)? == name.bytes(pool)?)
}

pub(super) fn host_record(
    hosts: &[super::HostSlot],
    pool: &BytePool<'_>,
    name: NameRef<'_>,
) -> Result<Option<CacheRecord>, Error> {
    if hosts.is_empty() {
        return Ok(None);
    }
    let name = name.bytes(pool)?;
    for row in hosts.iter().rev().filter_map(|slot| slot.0) {
        if pool.get_key(row.owner)? == name {
            return Ok(Some(row));
        }
    }
    Ok(None)
}

impl Cache<'_> {
    pub(super) fn host(&self, name: NameRef<'_>) -> Result<Option<CacheRecord>, Error> {
        host_record(self.host_rows(), &self.pool, name)
    }

    fn bucket_answers(
        &mut self,
        bucket: BucketId,
        name: NameRef<'_>,
        desired: u16,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<BucketAnswer, Error> {
        let mut found = false;
        for record in self.dynamic.records(bucket)? {
            let row = record?;
            if row.kind == Type::CNAME.0 && desired != Type::CNAME.0 && !found {
                let target = row.target.ok_or(Error::Malformed)?;
                return Ok(BucketAnswer::Alias(self.pool.scope().bind(target)));
            }
            if record_matches(row, name, desired, &self.pool)? {
                emit(row.scoped(&self.pool), &mut self.pool)?;
                found = true;
            }
        }
        Ok(if found {
            BucketAnswer::Rows
        } else {
            BucketAnswer::Miss
        })
    }

    /// Search hosts and live cache rows in source order. The callback can retain
    /// a row's payload across eviction; `Hit::Follow` transfers one target pin.
    pub fn lookup(
        &mut self,
        name: NameRef<'_>,
        desired: u16,
        now: AbsoluteTime,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<Hit, Error> {
        if let Some(host) = self.host(name)? {
            if type_matches(host.kind, desired) {
                emit(host.scoped(&self.pool), &mut self.pool)?;
                return Ok(Hit::Rows);
            }
            return Ok(Hit::Miss);
        }
        let Some(bucket) = self.dynamic.lookup(&mut self.pool, name, now.as_micros())? else {
            return Ok(Hit::Miss);
        };
        match self.bucket_answers(bucket, name, desired, emit)? {
            BucketAnswer::Rows => Ok(Hit::Rows),
            BucketAnswer::Miss => Ok(Hit::Miss),
            BucketAnswer::Alias(target) => {
                self.pool.retain(target)?;
                Ok(Hit::Follow(target))
            }
        }
    }

    pub(crate) fn ready_lookup(
        &mut self,
        name: NameRef<'_>,
        desired: u16,
        now: AbsoluteTime,
        mut emit: impl FnMut(RecordMeta, &mut BytePool<'_>) -> Result<(), Error>,
    ) -> Result<ReadyLookup, Error> {
        if let Some(host) = self.host(name)? {
            if type_matches(host.kind, desired) {
                emit(host.scoped(&self.pool), &mut self.pool)?;
                return Ok(ReadyLookup::Rows(Recency(None)));
            }
            return Ok(ReadyLookup::Miss(Recency::default()));
        }
        let bucket =
            match self
                .dynamic
                .probe(&self.pool, name.bytes(&self.pool)?, now.as_micros())?
            {
                LookupProbe::Found(id) => id,
                LookupProbe::ExpiryDue => return Ok(ReadyLookup::Deferred),
                LookupProbe::Miss => return Ok(ReadyLookup::Miss(Recency::default())),
            };
        Ok(match self.bucket_answers(bucket, name, desired, emit)? {
            BucketAnswer::Rows => ReadyLookup::Rows(Recency(Some(bucket))),
            BucketAnswer::Miss => ReadyLookup::Miss(Recency(Some(bucket))),
            BucketAnswer::Alias(_) => ReadyLookup::Deferred,
        })
    }

    pub(crate) fn commit_lookup(&mut self, recency: [Recency; 2]) -> Result<(), Error> {
        publish_recency(&mut self.dynamic, recency)
    }
}
